#pragma once

#include <cstddef>
#include <cstdint>
#include <condition_variable>
#include <string>
#include <functional>
#include <thread>
#include <atomic>
#include <mutex>
#include <chrono>
#include <winhttp.h>

namespace sniffer::gui
{
	struct WSGameData
	{
		uint64_t time;
		std::string source;       // "client" or "server"
		uint16_t packetId;
		std::string packetName;
		uint32_t length;
		std::string data;         // decoded protobuf JSON
	};

	enum class WSConnectionState
	{
		Disconnected,
		Connecting,
		Connected,
		Reconnecting,
		Failed
	};

	struct WSConfig
	{
		bool autoReconnect = true;
		uint32_t reconnectDelayMs = 3000;
		uint32_t maxReconnectAttempts = 5;
		uint32_t connectTimeoutMs = 10000;
		uint32_t receiveTimeoutMs = 30000;
		// sniffer-tool is a one-way publisher and does not consume client messages.
		// Enable this only when the server implements the app-level ping protocol.
		bool enableHeartbeat = false;
		uint32_t heartbeatIntervalMs = 15000;
		// Prevent a peer from growing the fragment buffer without a bound.
		size_t maxMessageSize = 8 * 1024 * 1024;
	};

	class WebSocketClient
	{
	public:
		using PacketCallback = std::function<void(const WSGameData&)>;
		using StateCallback = std::function<void(WSConnectionState)>;

		WebSocketClient();
		~WebSocketClient();

		bool Connect(const std::wstring& url, const WSConfig& config = WSConfig());
		void Disconnect();
		bool IsConnected() const;
		WSConnectionState GetState() const;

		void SetPacketCallback(PacketCallback callback);
		void SetStateCallback(StateCallback callback);

		bool SendText(const std::string& message);
		bool SendBinary(const void* data, size_t length);

	private:
		void ReceiveLoop();
		void HeartbeatLoop();
		bool ConnectInternal();
		void SetState(WSConnectionState state);
		void CleanupConnection();
		bool TryReconnect(bool force = false);
		bool WaitForStop(uint32_t timeoutMs);
		bool IsCurrentConnection(HINTERNET webSocket, uint64_t generation) const;
		void JoinWorker(std::thread& worker);

		HINTERNET m_Session = nullptr;
		HINTERNET m_Connection = nullptr;
		HINTERNET m_WebSocket = nullptr;

		std::atomic<bool> m_Running{ false };
		std::atomic<WSConnectionState> m_State{ WSConnectionState::Disconnected };

		std::thread m_ReceiveThread;
		std::thread m_HeartbeatThread;

		std::mutex m_CallbackMutex;
		std::mutex m_SendMutex;
		mutable std::mutex m_ConnectionMutex;
		std::mutex m_WakeMutex;
		std::condition_variable m_WakeCondition;

		PacketCallback m_PacketCallback;
		StateCallback m_StateCallback;

		std::wstring m_Url;
		WSConfig m_Config;
		uint32_t m_ReconnectAttempts = 0;

		std::atomic<int64_t> m_LastReceiveMs{ 0 };
		std::mutex m_ReconnectMutex;
		uint64_t m_ConnectionGeneration = 0;
		std::atomic<uint64_t> m_LifecycleToken{ 0 };
	};
}
