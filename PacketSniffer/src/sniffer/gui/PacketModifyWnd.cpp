#include "pch.h"
#include "PacketModifyWnd.h"

#include <sniffer/Language.h>

namespace sniffer::gui
{
	PacketModifyWnd::PacketModifyWnd() { }

	PacketModifyWnd& PacketModifyWnd::instance()
	{
		static PacketModifyWnd instance;
		return instance;
	}

	void PacketModifyWnd::Draw()
	{
		// Removed - WebSocket mode doesn't support packet modification
	}

	WndInfo& PacketModifyWnd::GetInfo()
	{
		static WndInfo info = { "Packet modify", false };
		return info;
	}
}
