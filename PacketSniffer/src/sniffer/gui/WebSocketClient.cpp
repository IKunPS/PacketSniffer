#include "pch.h"
#include "WebSocketClient.h"

#pragma comment(lib, "winhttp.lib")

namespace sniffer::gui
{
	static int64_t NowMs()
	{
		return std::chrono::duration_cast<std::chrono::milliseconds>(
			std::chrono::steady_clock::now().time_since_epoch()).count();
	}

	WebSocketClient::WebSocketClient()
	{
		m_Session = WinHttpOpen(L"PacketSniffer/1.0",
			WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
			WINHTTP_NO_PROXY_NAME,
			WINHTTP_NO_PROXY_BYPASS, 0);
	}

	WebSocketClient::~WebSocketClient()
	{
		Disconnect();
		if (m_Session)
			WinHttpCloseHandle(m_Session);
	}

	static std::wstring ParseHost(const std::wstring& url)
	{
		auto start = url.find(L"://");
		if (start == std::wstring::npos) start = 0;
		else start += 3;

		auto end = url.find(L'/', start);
		auto colon = url.find(L':', start);
		if (colon != std::wstring::npos && colon < end)
			return url.substr(start, colon - start);
		if (end != std::wstring::npos)
			return url.substr(start, end - start);
		return url.substr(start);
	}

	static int ParsePort(const std::wstring& url)
	{
		auto start = url.find(L"://");
		if (start == std::wstring::npos) start = 0;
		else start += 3;

		auto colon = url.find(L':', start);
		if (colon == std::wstring::npos)
			return INTERNET_DEFAULT_PORT;

		auto end = url.find(L'/', colon);
		std::wstring portStr;
		if (end != std::wstring::npos)
			portStr = url.substr(colon + 1, end - colon - 1);
		else
			portStr = url.substr(colon + 1);

		if (portStr.empty())
			return INTERNET_DEFAULT_PORT;
		return std::stoi(portStr);
	}

	static std::wstring ParsePath(const std::wstring& url)
	{
		auto start = url.find(L"://");
		if (start == std::wstring::npos) start = 0;
		else start += 3;

		auto pathStart = url.find(L'/', start);
		if (pathStart == std::wstring::npos)
			return L"/";
		return url.substr(pathStart);
	}

	bool WebSocketClient::Connect(const std::wstring& url, const WSConfig& config)
	{
		Disconnect();

		m_Url = url;
		m_Config = config;
		m_ReconnectAttempts = 0;

		SetState(WSConnectionState::Connecting);

		if (ConnectInternal())
		{
			m_Running = true;
			m_ReceiveThread = std::thread(&WebSocketClient::ReceiveLoop, this);

			if (m_Config.enableHeartbeat)
				m_HeartbeatThread = std::thread(&WebSocketClient::HeartbeatLoop, this);

			SetState(WSConnectionState::Connected);
			LOG_INFO("WebSocket connected to %ls", url.c_str());
			return true;
		}

		SetState(WSConnectionState::Failed);
		return false;
	}

	bool WebSocketClient::ConnectInternal()
	{
		if (!m_Session)
			return false;

		std::wstring host = ParseHost(m_Url);
		int port = ParsePort(m_Url);
		std::wstring path = ParsePath(m_Url);

		m_Connection = WinHttpConnect(m_Session, host.c_str(), port, 0);
		if (!m_Connection)
		{
			LOG_ERROR("WinHttpConnect failed: %lu", GetLastError());
			return false;
		}

		HINTERNET request = WinHttpOpenRequest(m_Connection, L"GET", path.c_str(),
			nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
		if (!request)
		{
			LOG_ERROR("WinHttpOpenRequest failed: %lu", GetLastError());
			WinHttpCloseHandle(m_Connection);
			m_Connection = nullptr;
			return false;
		}

		DWORD timeout = m_Config.connectTimeoutMs;
		WinHttpSetOption(request, WINHTTP_OPTION_CONNECT_TIMEOUT, &timeout, sizeof(timeout));
		WinHttpSetOption(request, WINHTTP_OPTION_RECEIVE_TIMEOUT, &m_Config.receiveTimeoutMs, sizeof(m_Config.receiveTimeoutMs));

		DWORD disableFlags = WINHTTP_PROTOCOL_FLAG_HTTP2;
		WinHttpSetOption(request, WINHTTP_OPTION_DISABLE_FEATURE, &disableFlags, sizeof(disableFlags));

		if (!WinHttpSetOption(request, WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, nullptr, 0))
		{
			LOG_ERROR("WinHttpSetOption UPGRADE_TO_WEB_SOCKET failed: %lu", GetLastError());
			WinHttpCloseHandle(request);
			WinHttpCloseHandle(m_Connection);
			m_Connection = nullptr;
			return false;
		}

		DWORD closeTimeout = 5000;
		WinHttpSetOption(request, WINHTTP_OPTION_WEB_SOCKET_CLOSE_TIMEOUT, &closeTimeout, sizeof(closeTimeout));

		if (!WinHttpSendRequest(request, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
			WINHTTP_NO_REQUEST_DATA, 0, 0, 0))
		{
			LOG_ERROR("WinHttpSendRequest failed: %lu", GetLastError());
			WinHttpCloseHandle(request);
			WinHttpCloseHandle(m_Connection);
			m_Connection = nullptr;
			return false;
		}

		if (!WinHttpReceiveResponse(request, nullptr))
		{
			LOG_ERROR("WinHttpReceiveResponse failed: %lu", GetLastError());
			WinHttpCloseHandle(request);
			WinHttpCloseHandle(m_Connection);
			m_Connection = nullptr;
			return false;
		}

		DWORD statusCode = 0;
		DWORD statusCodeSize = sizeof(statusCode);
		WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
			WINHTTP_HEADER_NAME_BY_INDEX, &statusCode, &statusCodeSize, WINHTTP_NO_HEADER_INDEX);

		if (statusCode != 101)
		{
			LOG_ERROR("WebSocket upgrade failed. HTTP status: %lu", statusCode);
			WinHttpCloseHandle(request);
			WinHttpCloseHandle(m_Connection);
			m_Connection = nullptr;
			return false;
		}

		m_WebSocket = WinHttpWebSocketCompleteUpgrade(request, 0);
		WinHttpCloseHandle(request);

		if (!m_WebSocket)
		{
			LOG_ERROR("WinHttpWebSocketCompleteUpgrade failed: %lu", GetLastError());
			WinHttpCloseHandle(m_Connection);
			m_Connection = nullptr;
			return false;
		}

		m_LastReceiveMs.store(NowMs());
		return true;
	}

	void WebSocketClient::Disconnect()
	{
		m_Running = false;

		HINTERNET ws = m_WebSocket;
		HINTERNET conn = m_Connection;
		m_WebSocket = nullptr;
		m_Connection = nullptr;

		if (ws)
			WinHttpCloseHandle(ws);
		if (conn)
			WinHttpCloseHandle(conn);

		if (m_ReceiveThread.joinable())
			m_ReceiveThread.join();
		if (m_HeartbeatThread.joinable())
			m_HeartbeatThread.join();

		SetState(WSConnectionState::Disconnected);
	}

	void WebSocketClient::CleanupConnection()
	{
		if (m_WebSocket)
		{
			WinHttpCloseHandle(m_WebSocket);
			m_WebSocket = nullptr;
		}
		if (m_Connection)
		{
			WinHttpCloseHandle(m_Connection);
			m_Connection = nullptr;
		}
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
		m_State.store(state);

		std::lock_guard<std::mutex> lock(m_CallbackMutex);
		if (m_StateCallback)
			m_StateCallback(state);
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
		if (!m_WebSocket || !IsConnected())
			return false;

		std::lock_guard<std::mutex> lock(m_SendMutex);

		DWORD err = WinHttpWebSocketSend(m_WebSocket,
			WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE,
			(PVOID)message.data(), (DWORD)message.size());

		if (err != ERROR_SUCCESS)
		{
			LOG_ERROR("WinHttpWebSocketSend failed: %lu", err);
			return false;
		}

		return true;
	}

	bool WebSocketClient::SendBinary(const void* data, size_t length)
	{
		if (!m_WebSocket || !IsConnected())
			return false;

		std::lock_guard<std::mutex> lock(m_SendMutex);

		DWORD err = WinHttpWebSocketSend(m_WebSocket,
			WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE,
			(PVOID)data, (DWORD)length);

		if (err != ERROR_SUCCESS)
		{
			LOG_ERROR("WinHttpWebSocketSend failed: %lu", err);
			return false;
		}

		return true;
	}

	bool WebSocketClient::TryReconnect()
	{
		std::lock_guard<std::mutex> lock(m_ReconnectMutex);

		if (!m_Running || !m_Config.autoReconnect)
			return false;

		if (m_State.load() == WSConnectionState::Connected && m_WebSocket)
			return true;

		SetState(WSConnectionState::Reconnecting);

		while (m_Running)
		{
			CleanupConnection();

			if (ConnectInternal())
			{
				m_ReconnectAttempts = 0;
				SetState(WSConnectionState::Connected);
				LOG_INFO("WebSocket reconnected successfully");
				return true;
			}

			m_ReconnectAttempts++;
			if (m_ReconnectAttempts >= m_Config.maxReconnectAttempts)
			{
				LOG_ERROR("Max reconnect attempts (%u) reached, giving up", m_Config.maxReconnectAttempts);
				m_Running = false;
				SetState(WSConnectionState::Failed);
				return false;
			}

			LOG_WARNING("Reconnect failed, attempt %u/%u, retrying in %u ms",
				m_ReconnectAttempts, m_Config.maxReconnectAttempts, m_Config.reconnectDelayMs);

			uint32_t slept = 0;
			while (slept < m_Config.reconnectDelayMs && m_Running)
			{
				std::this_thread::sleep_for(std::chrono::milliseconds(100));
				slept += 100;
			}
		}

		return false;
	}

	void WebSocketClient::HeartbeatLoop()
	{
		while (m_Running)
		{
			uint32_t slept = 0;
			while (slept < m_Config.heartbeatIntervalMs && m_Running)
			{
				std::this_thread::sleep_for(std::chrono::milliseconds(100));
				slept += 100;
			}

			if (!m_Running)
				break;

			if (m_State.load() == WSConnectionState::Connected && m_WebSocket)
			{
				std::lock_guard<std::mutex> lock(m_SendMutex);
				DWORD err = WinHttpWebSocketSend(m_WebSocket,
					WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE,
					(PVOID)"ping", 4);

				if (err != ERROR_SUCCESS)
					LOG_WARNING("Heartbeat ping failed: %lu", err);
			}

			int64_t elapsed = NowMs() - m_LastReceiveMs.load();
			if (m_State.load() == WSConnectionState::Connected &&
				elapsed > (int64_t)m_Config.receiveTimeoutMs * 2)
			{
				LOG_WARNING("WebSocket receive timeout (%lld ms), forcing reconnect", (long long)elapsed);
				if (m_Config.autoReconnect)
					TryReconnect();
			}
		}
	}

	void WebSocketClient::ReceiveLoop()
	{
		std::string accumulated;
		char buffer[65536];

		while (m_Running)
		{
			if (!m_WebSocket)
			{
				std::this_thread::sleep_for(std::chrono::milliseconds(100));
				continue;
			}

			DWORD bytesReceived = 0;
			WINHTTP_WEB_SOCKET_BUFFER_TYPE bufferType = WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE;

			DWORD err = WinHttpWebSocketReceive(m_WebSocket, buffer, sizeof(buffer) - 1,
				&bytesReceived, &bufferType);

			if (err != ERROR_SUCCESS)
			{
				if (err == ERROR_WINHTTP_OPERATION_CANCELLED)
					break;

				if (!m_Running)
					break;

				LOG_ERROR("WinHttpWebSocketReceive error: %lu", err);

				if (m_Config.autoReconnect)
				{
					if (TryReconnect())
						continue;
					break;
				}

				std::this_thread::sleep_for(std::chrono::milliseconds(1000));
				continue;
			}

			m_LastReceiveMs.store(NowMs());

			if (bytesReceived == 0)
				continue;

			buffer[bytesReceived] = '\0';

			if (bufferType == WINHTTP_WEB_SOCKET_UTF8_FRAGMENT_BUFFER_TYPE)
			{
				accumulated += buffer;
				continue;
			}

			if (bufferType == WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE)
			{
				std::string jsonStr;
				if (!accumulated.empty())
				{
					accumulated += buffer;
					jsonStr = std::move(accumulated);
					accumulated.clear();
				}
				else
				{
					jsonStr = buffer;
				}

				if (jsonStr == "pong" || jsonStr == "ping")
					continue;

				try
				{
					auto msg = nlohmann::json::parse(jsonStr);
					int msgType = msg["packetId"].get<int>();

					if (msgType == 1)
					{
						auto& data = msg["data"];
						WSGameData gd;
						gd.time = data["time"].get<uint64_t>();
						gd.source = data["source"].get<std::string>();
						gd.packetId = data["packetId"].get<uint16_t>();
						gd.packetName = data["packetName"].get<std::string>();
						gd.length = data["length"].get<uint32_t>();
						gd.data = data["data"].get<std::string>();

						std::lock_guard<std::mutex> lock(m_CallbackMutex);
						if (m_PacketCallback)
							m_PacketCallback(gd);
					}
				}
				catch (const std::exception& e)
				{
					LOG_ERROR("JSON parse error: %s", e.what());
				}
			}

			if (bufferType == WINHTTP_WEB_SOCKET_CLOSE_BUFFER_TYPE)
			{
				LOG_INFO("WebSocket closed by server");
				m_Running = false;
				SetState(WSConnectionState::Disconnected);
				break;
			}
		}
	}
}
