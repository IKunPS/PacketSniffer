#include "pch.h"
#include "WebSocketClient.h"

#include <cwctype>
#include <limits>
#include <stdexcept>

#pragma comment(lib, "winhttp.lib")

namespace sniffer::gui
{
	static int64_t NowMs()
	{
		return std::chrono::duration_cast<std::chrono::milliseconds>(
			std::chrono::steady_clock::now().time_since_epoch()).count();
	}

	namespace
	{
		struct ParsedUrl
		{
			std::wstring host;
			std::wstring path;
			INTERNET_PORT port = INTERNET_DEFAULT_PORT;
			DWORD requestFlags = 0;
		};

		bool ParsePort(const std::wstring& text, INTERNET_PORT& port)
		{
			if (text.empty())
				return false;

			unsigned long value = 0;
			constexpr unsigned long maxPort = (std::numeric_limits<INTERNET_PORT>::max)();
			for (const wchar_t ch : text)
			{
				if (ch < L'0' || ch > L'9')
					return false;
				const unsigned long digit = static_cast<unsigned long>(ch - L'0');
				if (value > (maxPort - digit) / 10)
					return false;
				value = value * 10 + digit;
			}

			port = static_cast<INTERNET_PORT>(value);
			return port != 0;
		}

		bool ParseUrl(const std::wstring& url, ParsedUrl& result)
		{
			const auto schemeEnd = url.find(L"://");
			if (schemeEnd == std::wstring::npos)
				return false;

			std::wstring scheme = url.substr(0, schemeEnd);
			for (auto& ch : scheme)
				ch = static_cast<wchar_t>(std::towlower(ch));

			const bool secure = scheme == L"wss";
			if (!secure && scheme != L"ws")
				return false;
			// URI fragments are client-side only and must not be sent in the request.
			if (url.find(L'#') != std::wstring::npos)
				return false;

			const size_t authorityStart = schemeEnd + 3;
			const size_t pathStart = url.find_first_of(L"/?", authorityStart);
			const size_t authorityEnd = pathStart == std::wstring::npos ? url.size() : pathStart;
			const std::wstring authority = url.substr(authorityStart, authorityEnd - authorityStart);
			if (authority.empty() || authority.find(L'@') != std::wstring::npos)
				return false;

			std::wstring portText;
			bool hasExplicitPort = false;
			if (authority.front() == L'[')
			{
				const auto closingBracket = authority.find(L']');
				if (closingBracket == std::wstring::npos || closingBracket == 1)
					return false;

				result.host = authority.substr(1, closingBracket - 1);
				if (closingBracket + 1 < authority.size())
				{
					if (authority[closingBracket + 1] != L':')
						return false;
					hasExplicitPort = true;
					portText = authority.substr(closingBracket + 2);
				}
			}
			else
			{
				const auto colon = authority.find(L':');
				// Unbracketed IPv6 addresses are ambiguous with a port.
				if (colon != std::wstring::npos && authority.find(L':', colon + 1) != std::wstring::npos)
					return false;

				if (colon == std::wstring::npos)
					result.host = authority;
				else
				{
					result.host = authority.substr(0, colon);
					hasExplicitPort = true;
					portText = authority.substr(colon + 1);
				}
			}

			if (result.host.empty())
				return false;

			result.port = secure ? 443 : 80;
			if (hasExplicitPort && !ParsePort(portText, result.port))
				return false;

			if (pathStart == std::wstring::npos)
				result.path = L"/";
			else if (url[pathStart] == L'?')
				result.path = L"/" + url.substr(pathStart);
			else
				result.path = url.substr(pathStart);

			result.requestFlags = secure ? WINHTTP_FLAG_SECURE : 0;
			return true;
		}

		void CloseHandleIfNeeded(HINTERNET handle)
		{
			if (handle)
				WinHttpCloseHandle(handle);
		}
	}

	WebSocketClient::WebSocketClient()
	{
		m_Session = WinHttpOpen(L"PacketSniffer/1.0",
			WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
			WINHTTP_NO_PROXY_NAME,
			WINHTTP_NO_PROXY_BYPASS, 0);
		if (!m_Session)
			LOG_ERROR("WinHttpOpen failed: %lu", GetLastError());
	}

	WebSocketClient::~WebSocketClient()
	{
		Disconnect();
		CloseHandleIfNeeded(m_Session);
		m_Session = nullptr;
	}

	bool WebSocketClient::Connect(const std::wstring& url, const WSConfig& config)
	{
		Disconnect();
		// Serialize a new handshake with reconnect attempts. Disconnect is kept
		// outside this lock so a worker currently reconnecting can be cancelled.
		std::unique_lock<std::mutex> reconnectLock(m_ReconnectMutex);

		if (!m_Session || url.empty())
		{
			SetState(WSConnectionState::Failed);
			return false;
		}

		m_Url = url;
		m_Config = config;
		// Zero values would otherwise create busy loops or effectively disable
		// the timeout used by the liveness checks.
		if (m_Config.connectTimeoutMs == 0)
			m_Config.connectTimeoutMs = 10000;
		if (m_Config.receiveTimeoutMs == 0)
			m_Config.receiveTimeoutMs = 30000;
		if (m_Config.enableHeartbeat && m_Config.heartbeatIntervalMs == 0)
			m_Config.heartbeatIntervalMs = 1000;
		if (m_Config.maxMessageSize == 0)
			m_Config.maxMessageSize = 8 * 1024 * 1024;
		m_ReconnectAttempts = 0;

		SetState(WSConnectionState::Connecting);

		// Keep the existing synchronous API contract: a successful return means
		// the handshake completed and worker threads were started.
		if (!ConnectInternal())
		{
			SetState(WSConnectionState::Failed);
			return false;
		}

		bool workersStarted = false;
		{
			// Keep publication of the running flag and worker handles atomic with
			// Disconnect's connection cleanup. This prevents a concurrent manual
			// disconnect from leaving orphan workers after a successful handshake.
			std::lock_guard<std::mutex> connectionLock(m_ConnectionMutex);
			if (!m_WebSocket)
				workersStarted = false;
			else
			{
				m_Running = true;
				m_ReceiveThread = std::thread(&WebSocketClient::ReceiveLoop, this);

				if (m_Config.enableHeartbeat)
					m_HeartbeatThread = std::thread(&WebSocketClient::HeartbeatLoop, this);
				workersStarted = true;
			}
		}
		if (!workersStarted)
		{
			SetState(WSConnectionState::Failed);
			return false;
		}

		reconnectLock.unlock();
		SetState(WSConnectionState::Connected);
		LOG_INFO("WebSocket connected to %ls", url.c_str());
		return true;
	}

	bool WebSocketClient::ConnectInternal()
	{
		if (!m_Session)
			return false;
		const uint64_t lifecycleToken = m_LifecycleToken.load();

		ParsedUrl parsedUrl;
		if (!ParseUrl(m_Url, parsedUrl))
		{
			LOG_ERROR("Invalid WebSocket URL: %ls", m_Url.c_str());
			return false;
		}

		HINTERNET connection = WinHttpConnect(m_Session, parsedUrl.host.c_str(), parsedUrl.port, 0);
		if (!connection)
		{
			LOG_ERROR("WinHttpConnect failed: %lu", GetLastError());
			return false;
		}

		HINTERNET request = WinHttpOpenRequest(connection, L"GET", parsedUrl.path.c_str(),
			nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, parsedUrl.requestFlags);
		if (!request)
		{
			LOG_ERROR("WinHttpOpenRequest failed: %lu", GetLastError());
			CloseHandleIfNeeded(connection);
			return false;
		}

		DWORD timeout = m_Config.connectTimeoutMs;
		if (!WinHttpSetOption(request, WINHTTP_OPTION_CONNECT_TIMEOUT, &timeout, sizeof(timeout)))
			LOG_WARNING("Failed to set WebSocket connect timeout: %lu", GetLastError());
		DWORD receiveTimeout = m_Config.receiveTimeoutMs;
		if (!WinHttpSetOption(request, WINHTTP_OPTION_RECEIVE_TIMEOUT, &receiveTimeout, sizeof(receiveTimeout)))
			LOG_WARNING("Failed to set WebSocket receive timeout: %lu", GetLastError());

		DWORD disableFlags = WINHTTP_PROTOCOL_FLAG_HTTP2;
		WinHttpSetOption(request, WINHTTP_OPTION_DISABLE_FEATURE, &disableFlags, sizeof(disableFlags));

		if (!WinHttpSetOption(request, WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, nullptr, 0))
		{
			LOG_ERROR("WinHttpSetOption UPGRADE_TO_WEB_SOCKET failed: %lu", GetLastError());
			CloseHandleIfNeeded(request);
			CloseHandleIfNeeded(connection);
			return false;
		}

		DWORD closeTimeout = 5000;
		WinHttpSetOption(request, WINHTTP_OPTION_WEB_SOCKET_CLOSE_TIMEOUT, &closeTimeout, sizeof(closeTimeout));

		if (!WinHttpSendRequest(request, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
			WINHTTP_NO_REQUEST_DATA, 0, 0, 0))
		{
			LOG_ERROR("WinHttpSendRequest failed: %lu", GetLastError());
			CloseHandleIfNeeded(request);
			CloseHandleIfNeeded(connection);
			return false;
		}

		if (!WinHttpReceiveResponse(request, nullptr))
		{
			LOG_ERROR("WinHttpReceiveResponse failed: %lu", GetLastError());
			CloseHandleIfNeeded(request);
			CloseHandleIfNeeded(connection);
			return false;
		}

		DWORD statusCode = 0;
		DWORD statusCodeSize = sizeof(statusCode);
		if (!WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
			WINHTTP_HEADER_NAME_BY_INDEX, &statusCode, &statusCodeSize, WINHTTP_NO_HEADER_INDEX))
		{
			LOG_ERROR("WinHttpQueryHeaders failed: %lu", GetLastError());
			CloseHandleIfNeeded(request);
			CloseHandleIfNeeded(connection);
			return false;
		}

		if (statusCode != 101)
		{
			LOG_ERROR("WebSocket upgrade failed. HTTP status: %lu", statusCode);
			CloseHandleIfNeeded(request);
			CloseHandleIfNeeded(connection);
			return false;
		}

		HINTERNET webSocket = WinHttpWebSocketCompleteUpgrade(request, 0);
		// The request handle is no longer needed after the upgrade.
		CloseHandleIfNeeded(request);

		if (!webSocket)
		{
			LOG_ERROR("WinHttpWebSocketCompleteUpgrade failed: %lu", GetLastError());
			CloseHandleIfNeeded(connection);
			return false;
		}

		// A manual Disconnect may race with a handshake. Do not publish a newly
		// opened socket after shutdown has already been requested.
		if (lifecycleToken != m_LifecycleToken.load())
		{
			CloseHandleIfNeeded(webSocket);
			CloseHandleIfNeeded(connection);
			return false;
		}

		bool published = false;
		{
			std::lock_guard<std::mutex> lock(m_ConnectionMutex);
			if (lifecycleToken == m_LifecycleToken.load())
			{
				m_Connection = connection;
				m_WebSocket = webSocket;
				++m_ConnectionGeneration;
				published = true;
			}
		}

		if (!published)
		{
			CloseHandleIfNeeded(webSocket);
			CloseHandleIfNeeded(connection);
			return false;
		}

		m_LastReceiveMs.store(NowMs());
		return true;
	}

	void WebSocketClient::Disconnect()
	{
		m_Running = false;
		m_WakeCondition.notify_all();
		{
			// Serialize the lifecycle token update with publication of a completed
			// handshake, so a connection cannot appear after shutdown begins.
			std::lock_guard<std::mutex> connectionLock(m_ConnectionMutex);
			m_LifecycleToken.fetch_add(1);
		}

		// Closing the WebSocket handle cancels a blocking Receive call. Keep
		// this before joining the workers so shutdown does not wait for a read
		// timeout.
		CleanupConnection();

		JoinWorker(m_ReceiveThread);
		JoinWorker(m_HeartbeatThread);

		SetState(WSConnectionState::Disconnected);
	}

	void WebSocketClient::CleanupConnection()
	{
		HINTERNET webSocket = nullptr;
		HINTERNET connection = nullptr;
		{
			// Serialize close with sends. Receive is deliberately not serialized:
			// WinHTTP uses handle close to cancel a pending receive.
			std::lock_guard<std::mutex> sendLock(m_SendMutex);
			std::lock_guard<std::mutex> connectionLock(m_ConnectionMutex);
			webSocket = m_WebSocket;
			connection = m_Connection;
			m_WebSocket = nullptr;
			m_Connection = nullptr;
			++m_ConnectionGeneration;
		}

		CloseHandleIfNeeded(webSocket);
		CloseHandleIfNeeded(connection);
	}

	bool WebSocketClient::IsConnected() const
	{
		return m_State.load() == WSConnectionState::Connected;
	}

	WSConnectionState WebSocketClient::GetState() const
	{
		return m_State.load();
	}

	void WebSocketClient::SetState(WSConnectionState state)
	{
		StateCallback callback;
		{
			std::lock_guard<std::mutex> lock(m_CallbackMutex);
			if (m_State.exchange(state) == state)
				return;
			callback = m_StateCallback;
		}

		// Never invoke user code while holding the callback mutex. A callback is
		// then free to replace itself or initiate a disconnect safely.
		if (callback)
			callback(state);
	}

	void WebSocketClient::SetPacketCallback(PacketCallback callback)
	{
		std::lock_guard<std::mutex> lock(m_CallbackMutex);
		m_PacketCallback = std::move(callback);
	}

	void WebSocketClient::SetStateCallback(StateCallback callback)
	{
		std::lock_guard<std::mutex> lock(m_CallbackMutex);
		m_StateCallback = std::move(callback);
	}

	bool WebSocketClient::SendText(const std::string& message)
	{
		if (message.size() > (std::numeric_limits<DWORD>::max)())
			return false;

		std::lock_guard<std::mutex> sendLock(m_SendMutex);
		std::lock_guard<std::mutex> connectionLock(m_ConnectionMutex);
		if (!m_WebSocket || !IsConnected())
			return false;

		DWORD err = WinHttpWebSocketSend(m_WebSocket,
			WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE,
			message.empty() ? nullptr : const_cast<char*>(message.data()),
			static_cast<DWORD>(message.size()));

		if (err != ERROR_SUCCESS)
		{
			LOG_ERROR("WinHttpWebSocketSend failed: %lu", err);
			return false;
		}

		return true;
	}

	bool WebSocketClient::SendBinary(const void* data, size_t length)
	{
		if ((data == nullptr && length != 0) || length > (std::numeric_limits<DWORD>::max)())
			return false;

		std::lock_guard<std::mutex> sendLock(m_SendMutex);
		std::lock_guard<std::mutex> connectionLock(m_ConnectionMutex);
		if (!m_WebSocket || !IsConnected())
			return false;

		DWORD err = WinHttpWebSocketSend(m_WebSocket,
			WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE,
			const_cast<void*>(data), static_cast<DWORD>(length));

		if (err != ERROR_SUCCESS)
		{
			LOG_ERROR("WinHttpWebSocketSend failed: %lu", err);
			return false;
		}

		return true;
	}

	bool WebSocketClient::TryReconnect(bool force)
	{
		std::lock_guard<std::mutex> lock(m_ReconnectMutex);

		if (!m_Running || !m_Config.autoReconnect)
			return false;

		if (m_Config.maxReconnectAttempts == 0)
		{
			m_Running = false;
			m_WakeCondition.notify_all();
			CleanupConnection();
			SetState(WSConnectionState::Failed);
			return false;
		}

		{
			std::lock_guard<std::mutex> connectionLock(m_ConnectionMutex);
			if (!force && m_State.load() == WSConnectionState::Connected && m_WebSocket)
				return true;
		}

		SetState(WSConnectionState::Reconnecting);

		while (m_Running)
		{
			CleanupConnection();

			if (ConnectInternal())
			{
				if (!m_Running)
				{
					CleanupConnection();
					return false;
				}
				m_ReconnectAttempts = 0;
				SetState(WSConnectionState::Connected);
				LOG_INFO("WebSocket reconnected successfully");
				return true;
			}

			++m_ReconnectAttempts;
			if (m_ReconnectAttempts >= m_Config.maxReconnectAttempts)
			{
				LOG_ERROR("Max reconnect attempts (%u) reached, giving up", m_Config.maxReconnectAttempts);
				m_Running = false;
				m_WakeCondition.notify_all();
				SetState(WSConnectionState::Failed);
				return false;
			}

			LOG_WARNING("Reconnect failed, attempt %u/%u, retrying in %u ms",
				m_ReconnectAttempts, m_Config.maxReconnectAttempts, m_Config.reconnectDelayMs);

			if (WaitForStop(m_Config.reconnectDelayMs))
				break;
		}

		return false;
	}

	bool WebSocketClient::WaitForStop(uint32_t timeoutMs)
	{
		std::unique_lock<std::mutex> lock(m_WakeMutex);
		return m_WakeCondition.wait_for(lock, std::chrono::milliseconds(timeoutMs),
			[this] { return !m_Running.load(); });
	}

	bool WebSocketClient::IsCurrentConnection(HINTERNET webSocket, uint64_t generation) const
	{
		std::lock_guard<std::mutex> lock(m_ConnectionMutex);
		return m_WebSocket == webSocket && m_ConnectionGeneration == generation;
	}

	void WebSocketClient::JoinWorker(std::thread& worker)
	{
		if (!worker.joinable())
			return;

		if (worker.get_id() == std::this_thread::get_id())
		{
			// A user callback may request Disconnect from the receive thread. A
			// thread cannot join itself; detach it after cancellation instead of
			// terminating the process in std::thread::~thread.
			worker.detach();
			return;
		}

		worker.join();
	}

	void WebSocketClient::HeartbeatLoop()
	{
		while (m_Running)
		{
			if (WaitForStop(m_Config.heartbeatIntervalMs))
				break;

			bool pingFailed = false;
			{
				std::lock_guard<std::mutex> sendLock(m_SendMutex);
				std::lock_guard<std::mutex> connectionLock(m_ConnectionMutex);
				if (m_State.load() == WSConnectionState::Connected && m_WebSocket)
				{
					// WinHTTP exposes message/fragment/close buffer types only; use an
					// application-level ping for servers that explicitly support it.
					static constexpr char ping[] = "ping";
					DWORD err = WinHttpWebSocketSend(m_WebSocket,
						WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE,
						const_cast<char*>(ping), sizeof(ping) - 1);
					pingFailed = err != ERROR_SUCCESS;
					if (pingFailed)
						LOG_WARNING("Heartbeat ping failed: %lu", err);
				}
			}

			const int64_t elapsed = NowMs() - m_LastReceiveMs.load();
			if (m_Running && m_State.load() == WSConnectionState::Connected &&
				(pingFailed || elapsed > static_cast<int64_t>(m_Config.receiveTimeoutMs) * 2))
			{
				LOG_WARNING("WebSocket heartbeat timeout (%lld ms), forcing reconnect", (long long)elapsed);
				if (m_Config.autoReconnect)
					TryReconnect(true);
				else
				{
					m_Running = false;
					m_WakeCondition.notify_all();
					SetState(WSConnectionState::Failed);
				}
			}
		}
	}

	void WebSocketClient::ReceiveLoop()
	{
		std::string accumulated;
		std::vector<char> buffer(64 * 1024);

		while (m_Running)
		{
			HINTERNET webSocket = nullptr;
			uint64_t generation = 0;
			{
				std::lock_guard<std::mutex> connectionLock(m_ConnectionMutex);
				webSocket = m_WebSocket;
				generation = m_ConnectionGeneration;
			}

			if (!webSocket)
			{
				WaitForStop(100);
				continue;
			}

			DWORD bytesReceived = 0;
			WINHTTP_WEB_SOCKET_BUFFER_TYPE bufferType = WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE;
			DWORD err = WinHttpWebSocketReceive(webSocket, buffer.data(),
				static_cast<DWORD>(buffer.size()), &bytesReceived, &bufferType);

			if (err != ERROR_SUCCESS)
			{
				if (!m_Running)
					break;

				// A heartbeat-triggered reconnect closes the old handle to cancel
				// this receive. Continue on the newly published connection.
				if (err == ERROR_WINHTTP_OPERATION_CANCELLED &&
					!IsCurrentConnection(webSocket, generation))
				{
					accumulated.clear();
					continue;
				}

				// A receive timeout is expected when the peer is idle. Heartbeat
				// owns liveness decisions, so do not reconnect on every timeout.
				if (err == ERROR_WINHTTP_TIMEOUT && IsCurrentConnection(webSocket, generation))
					continue;

				LOG_ERROR("WinHttpWebSocketReceive error: %lu", err);
				accumulated.clear();

				if (m_Config.autoReconnect && TryReconnect(true))
					continue;
				if (m_State.load() == WSConnectionState::Failed)
					break;

				m_Running = false;
				m_WakeCondition.notify_all();
				CleanupConnection();
				SetState(WSConnectionState::Failed);
				break;
			}

			m_LastReceiveMs.store(NowMs());
			if (!IsCurrentConnection(webSocket, generation))
			{
				accumulated.clear();
				continue;
			}

			if (bufferType == WINHTTP_WEB_SOCKET_CLOSE_BUFFER_TYPE)
			{
				LOG_INFO("WebSocket closed by server");
				accumulated.clear();
				if (m_Config.autoReconnect && TryReconnect(true))
					continue;
				if (m_State.load() == WSConnectionState::Failed)
					break;

				m_Running = false;
				m_WakeCondition.notify_all();
				CleanupConnection();
				SetState(WSConnectionState::Disconnected);
				break;
			}

			const bool isTextFragment = bufferType == WINHTTP_WEB_SOCKET_UTF8_FRAGMENT_BUFFER_TYPE;
			const bool isTextMessage = bufferType == WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE;
			const bool isBinary = bufferType == WINHTTP_WEB_SOCKET_BINARY_FRAGMENT_BUFFER_TYPE ||
				bufferType == WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE;

			if (isBinary)
			{
				// sniffer-tool sends JSON text frames. Do not attempt to parse binary
				// payloads as UTF-8 or let them contaminate the next text message.
				LOG_WARNING("Ignoring unsupported binary WebSocket message (%lu bytes)", bytesReceived);
				accumulated.clear();
				continue;
			}

			if (bytesReceived == 0)
				continue;

			if (!isTextFragment && !isTextMessage)
			{
				LOG_WARNING("Ignoring unsupported WebSocket buffer type: %d", static_cast<int>(bufferType));
				accumulated.clear();
				continue;
			}

			if (accumulated.size() + bytesReceived > m_Config.maxMessageSize)
			{
				LOG_WARNING("Dropping oversized WebSocket message (limit: %zu bytes)", m_Config.maxMessageSize);
				accumulated.clear();
				continue;
			}

			accumulated.append(buffer.data(), bytesReceived);
			if (isTextFragment)
				continue;

			std::string jsonStr = std::move(accumulated);
			accumulated.clear();
			if (jsonStr == "pong" || jsonStr == "ping")
				continue;

			try
			{
				auto msg = nlohmann::json::parse(jsonStr);
				if (!msg.is_object() || !msg.contains("packetId") ||
					(!msg["packetId"].is_number_integer() && !msg["packetId"].is_number_unsigned()))
				{
					LOG_WARNING("Ignoring WebSocket message without a numeric packetId");
					continue;
				}

				const int64_t msgType = msg["packetId"].get<int64_t>();
				if (msgType != 1)
					continue;

				const auto& data = msg.at("data");
				if (!data.is_object())
					throw std::runtime_error("data is not an object");

				WSGameData gameData;
				gameData.time = data.at("time").get<uint64_t>();
				gameData.source = data.at("source").get<std::string>();
				gameData.packetId = data.at("packetId").get<uint16_t>();
				gameData.packetName = data.at("packetName").get<std::string>();
				gameData.length = data.at("length").get<uint32_t>();
				gameData.data = data.at("data").get<std::string>();

				PacketCallback callback;
				{
					std::lock_guard<std::mutex> lock(m_CallbackMutex);
					callback = m_PacketCallback;
				}
				if (callback)
					callback(gameData);
			}
			catch (const std::exception& e)
			{
				LOG_ERROR("JSON parse/validation error: %s", e.what());
			}
		}
	}
}
