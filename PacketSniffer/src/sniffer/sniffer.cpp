#include <pch.h>
#include "sniffer.h"

#include <cheat-base/globals.h>
#include <sniffer/packet/PacketManager.h>
#include <sniffer/filter/FilterManager.h>
#include <sniffer/gui/SnifferWnd.h>
#include <sniffer/Config.h>
#include <sniffer/Language.h>

namespace sniffer
{
	static void OnRender();

	void Run()
	{
		Logger::SetLevel(Logger::Level::Debug);

		config::Initialize("cfg.json");
		config::SetupUpdate(&events::RenderEvent);

		// Initialize language system
		auto& lang = Language::instance();
		auto& langConfig = Config::instance().f_Language;
		if (!langConfig.value().empty())
			lang.SetLanguage(langConfig.value());
		else if (!lang.GetCurrentLanguage().empty())
			langConfig = lang.GetCurrentLanguage();

		events::RenderEvent += FUNCTION_HANDLER(OnRender);

		filter::FilterManager::Run();
		packet::PacketManager::Run();
	}

	static void OnRender()
	{
		packet::PacketManager::Update();

		auto& wnd = gui::SnifferWnd::instance();
		wnd.Draw();
	}
}
