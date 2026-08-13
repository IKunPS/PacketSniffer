#include "pch.h"
#include "SettingsWnd.h"

#include <sniffer/Config.h>
#include <sniffer/packet/PacketManager.h>
#include <sniffer/Language.h>

namespace sniffer::gui
{
	SettingsWnd::SettingsWnd()
	{ }

	SettingsWnd& SettingsWnd::instance()
	{
		static SettingsWnd instance;
		return instance;
	}

	void SettingsWnd::Draw()
	{
		auto& config = Config::instance();

		if (ImGui::BeginGroupPanel(_L("Packet")))
		{
			bool packetLevelFilterChanged = ConfigWidget(_L("Packet level filter"), config.f_PacketLevelFilter,
				_L("Filtering will be executed on the packet level,\nso packets will not be saved if they don't pass filter conditions."
					"\nFiltered packets will not be passed to modify scripts.\nIt helps reduce memory consumption."));
			if (packetLevelFilterChanged && config.f_PacketLevelFilter && config.f_PassThroughMode)
				config.f_PassThroughMode = false;

			if (config.f_PacketLevelFilter)
				ImGui::BeginDisabled();

			ConfigWidget(_L("Pass-through mode"), config.f_PassThroughMode, _L("If enabled, packets will pass filters but won't save.\nNot compatible with packet level filter."
				"\nModify scripts will also be ignored.\nUseful for filter script logging without eating too much memory."));

			if (config.f_PacketLevelFilter)
				ImGui::EndDisabled();

			ConfigWidget(_L("Save packets to file"), config.f_SavePacketsToFile, _L("Save received packets to packets.jsonl in the app directory."));
		}
		ImGui::EndGroupPanel();

		if (ImGui::BeginGroupPanel(_L("Display")))
		{
			ConfigWidget(_L("Scroll following"), config.f_ScrollFollowing, _L("Follow items when new data appears above the scroll region."));
		}
		ImGui::EndGroupPanel();

		if (ImGui::BeginGroupPanel(_L("Language")))
		{
			auto& lang = Language::instance();
			auto& available = lang.GetAvailableLanguages();

			if (ImGui::BeginCombo("##lang", lang.GetCurrentLanguage().c_str()))
			{
				for (auto& code : available)
				{
					bool selected = (code == lang.GetCurrentLanguage());
					if (ImGui::Selectable(code.c_str(), selected))
					{
						lang.SetLanguage(code);
						config.f_Language = code;
					}
					if (selected)
						ImGui::SetItemDefaultFocus();
				}
				ImGui::EndCombo();
			}
		}
		ImGui::EndGroupPanel();
	}

	WndInfo& SettingsWnd::GetInfo()
	{
		static WndInfo info = { "Settings", true };
		return info;
	}
}
