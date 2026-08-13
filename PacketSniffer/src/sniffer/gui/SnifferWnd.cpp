#include <pch.h>
#include "SnifferWnd.h"

#include <psapi.h>

#include <imgui_internal.h>

#include <sniffer/packet/PacketManager.h>
#include <sniffer/packet/PacketDumper.h>
#include <sniffer/Config.h>
#include <sniffer/gui/FavoritePacketWnd.h>
#include <sniffer/gui/CapturePacketWnd.h>
#include <sniffer/gui/SettingsWnd.h>
#include <sniffer/gui/FilterWnd.h>
#include <sniffer/gui/WebSocketClient.h>

#include <sniffer/Language.h>

namespace sniffer::gui
{
	static size_t _memoryUsage = 0;
	static int64_t _memoryUsageDiff = 0;

	static size_t _packetCount = 0;
	static int64_t _packetCountDiff = 0;

	static WebSocketClient s_WSClient;

	SnifferWnd::SnifferWnd()
	{
		auto& filterWnd = FilterWnd::instance();

	#define ADD_WINDOW(cls) 																								\
		{																													\
			auto& info = cls::instance().GetInfo();																			\
			m_WindowsToggle.push_back({ &cls::instance(), 																	\
				config::CreateField<bool>(info.name, info.name, "sniffer::gui", false, info.defaultOpened) });\
		}

		ADD_WINDOW(SettingsWnd);
		ADD_WINDOW(FilterWnd);
		ADD_WINDOW(FavoritePacketWnd);
		ADD_WINDOW(CapturePacketWnd);

	#undef ADD_WINDOW

		// Setup WebSocket client callback
		s_WSClient.SetPacketCallback([](const WSGameData& gd) {
			if (Config::instance().f_SavePacketsToFile)
				packet::PacketDumper::instance().Dump(gd.time, gd.source, gd.packetId, gd.packetName, gd.length, gd.data);

			packet::RawPacketData raw;
			raw.direction = (gd.source == "client") ? packet::NetIODirection::Send : packet::NetIODirection::Recv;
			raw.messageID = gd.packetId;
			raw.timestamp = time(nullptr);
			raw.packetName = gd.packetName;

			// Store the decoded JSON as content bytes for display
			raw.content.assign(gd.data.begin(), gd.data.end());

			packet::PacketManager::PushRawData(std::move(raw));
		});

		s_WSClient.SetStateCallback([](WSConnectionState state) {
			packet::PacketManager::SetConnected(state == WSConnectionState::Connected);
		});

		Config::instance().f_SavePacketsToFile.FieldChangedEvent += LAMBDA_HANDLER([](bool& newValue) {
			if (!newValue)
				packet::PacketDumper::instance().Close();
		});
	}

	SnifferWnd& SnifferWnd::instance()
	{
		static SnifferWnd instance;
		return instance;
	}

#undef min
#undef max

	static void UpdatePacketCount()
	{
		UPDATE_DELAY(500);

		size_t newSize = packet::PacketManager::GetPacketCount();
		_packetCountDiff = static_cast<int64_t>(newSize) - static_cast<int64_t>(_packetCount);
		_packetCount = newSize;
	}

	static void UpdateMemoryUsage()
	{
		UPDATE_DELAY(2000);

		PROCESS_MEMORY_COUNTERS counters {};
		if (!GetProcessMemoryInfo(GetCurrentProcess(), &counters, sizeof(counters)))
			return;

		size_t newSize = counters.WorkingSetSize / static_cast<SIZE_T>(1024 * 1024);

		_memoryUsageDiff = static_cast<int64_t>(newSize) - static_cast<int64_t>(_memoryUsage);
		_memoryUsage = newSize;
	}

	void SnifferWnd::Draw()
	{

		Config& config = Config::instance();
		static ImGuiDockNodeFlags dockspace_flags = ImGuiDockNodeFlags_None;

		ImGuiWindowFlags window_flags = ImGuiWindowFlags_MenuBar | ImGuiWindowFlags_NoDocking;
		if (config.f_Fullscreen)
		{
			const ImGuiViewport* viewport = ImGui::GetMainViewport();
			ImGui::SetNextWindowPos(viewport->WorkPos);
			ImGui::SetNextWindowSize(viewport->WorkSize);
			ImGui::SetNextWindowViewport(viewport->ID);
			ImGui::PushStyleVar(ImGuiStyleVar_WindowRounding, 0.0f);
			ImGui::PushStyleVar(ImGuiStyleVar_WindowBorderSize, 0.0f);
			window_flags |= ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoCollapse | ImGuiWindowFlags_NoResize | ImGuiWindowFlags_NoMove;
			window_flags |= ImGuiWindowFlags_NoBringToFrontOnFocus | ImGuiWindowFlags_NoNavFocus;
		}
		else
		{
			dockspace_flags &= ~ImGuiDockNodeFlags_PassthruCentralNode;
		}

		if (dockspace_flags & ImGuiDockNodeFlags_PassthruCentralNode)
			window_flags |= ImGuiWindowFlags_NoBackground;

		ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(0.0f, 0.0f));
		{
			std::string windowTitle = std::string(_L("Packet sniffer")) + "###PacketSnifferMain";
			ImGui::Begin(windowTitle.c_str(), nullptr, window_flags);
		}
		ImGui::PopStyleVar();

		if (config.f_Fullscreen)
			ImGui::PopStyleVar(2);

		ImGuiIO& io = ImGui::GetIO();
		IM_ASSERT(io.ConfigFlags & ImGuiConfigFlags_DockingEnable);

		ImGuiID dockspace_id = ImGui::GetID("PSDS");
		ImGui::DockSpace(dockspace_id, ImVec2(0.0f, 0.0f), dockspace_flags);

		if (ImGui::BeginMenuBar())
		{
			if (ImGui::BeginMenu(_L("Options")))
			{
				if (ImGui::MenuItem(_L("Fullscreen"), nullptr, config.f_Fullscreen.pointer()))
					config.f_Fullscreen.FireChanged();

				// WebSocket connect/disconnect
				WSConnectionState wsState = s_WSClient.GetState();
				if (wsState == WSConnectionState::Connected)
				{
					if (ImGui::MenuItem(_L("Disconnect WS")))
						s_WSClient.Disconnect();
				}
				else if (wsState == WSConnectionState::Connecting || wsState == WSConnectionState::Reconnecting)
				{
					ImGui::Text(_L("Connecting to Rust sniffer..."));
				}
				else
				{
					if (ImGui::MenuItem(_L("Connect WS")))
						s_WSClient.Connect(L"ws://localhost:8080");
				}
				ImGui::EndMenu();
			}

			if (ImGui::BeginMenu(_L("Windows")))
			{
				for (auto& [window, enabled] : m_WindowsToggle)
				{
					std::string menuLabel = std::string(_L(window->GetInfo().name.c_str())) + "###" + window->GetInfo().name;
					if (ImGui::MenuItem(menuLabel.c_str(), nullptr, enabled.pointer()))
					{
						enabled.FireChanged();
					}
				}
				ImGui::EndMenu();
			}

			float currX = ImGui::GetContentRegionMax().x;
			const char* connectionStatusText;
			ImColor connectionStatusColor;
			switch (s_WSClient.GetState())
			{
			case WSConnectionState::Connected:
				connectionStatusText = _L("Connected");
				connectionStatusColor = ImColor(0.08f, 0.89f, 0.09f);
				break;
			case WSConnectionState::Connecting:
				connectionStatusText = _L("Connecting to Rust sniffer...");
				connectionStatusColor = ImColor(1.0f, 1.0f, 0.0f);
				break;
			case WSConnectionState::Reconnecting:
				connectionStatusText = _L("Reconnecting...");
				connectionStatusColor = ImColor(1.0f, 0.6f, 0.0f);
				break;
			case WSConnectionState::Failed:
				connectionStatusText = _L("Connection Failed");
				connectionStatusColor = ImColor(0.90f, 0.05f, 0.12f);
				break;
			default:
				connectionStatusText = _L("Disconnected");
				connectionStatusColor = ImColor(0.90f, 0.05f, 0.12f);
				break;
			}

			currX -= ImGui::CalcTextSize(connectionStatusText).x + ImGui::GetStyle().ItemSpacing.x;
			ImGui::SameLine(currX, 0.0f);
			ImGui::TextColored(connectionStatusColor, connectionStatusText);

			UpdateMemoryUsage();
			auto memoryUsageText = fmt::vformat(_L("MemUsage: {:d} MB | {:+d}"), fmt::make_format_args(_memoryUsage, _memoryUsageDiff));
			currX -= ImGui::CalcTextSize(memoryUsageText.c_str()).x + ImGui::GetStyle().ItemSpacing.x;
			ImGui::SameLine(currX, 0.0f);
			ImGui::Text(memoryUsageText.c_str());

			UpdatePacketCount();
			auto packetCountText = fmt::vformat(_L("Packets: {:d} | {:+d}"), fmt::make_format_args(_packetCount, _packetCountDiff));
			currX -= ImGui::CalcTextSize(packetCountText.c_str()).x + ImGui::GetStyle().ItemSpacing.x;
			ImGui::SameLine(currX, 0.0f);
			ImGui::Text(packetCountText.c_str());

			ImGui::EndMenuBar();
		}
		ImGui::End();

		for (auto& [window, enabled] : m_WindowsToggle)
		{
			if (!enabled)
				continue;

			auto& info = window->GetInfo();
			std::string title = std::string(_L(info.name.c_str())) + "###" + info.name;
			if (ImGui::Begin(title.c_str(), enabled.pointer(), info.flags))
			{
				window->Draw();
			}
			ImGui::End();

			if (!enabled)
				enabled.FireChanged();
		}
	}
}
