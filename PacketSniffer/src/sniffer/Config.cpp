#include "pch.h"
#include "Config.h"

namespace sniffer
{
	Config::Config() :
		NF(f_Language, "Language", "Sniffer::Settings", ""),

		NF(f_ScrollFollowing, "Scroll following", "Sniffer::Settings", true),
		NF(f_Fullscreen, "Fullscreen", "Sniffer::Settings", true),
		NF(f_PacketLevelFilter, "Packet level filter", "Sniffer::Settings", false),
		NF(f_PassThroughMode, "Pass-through mode", "Sniffer::Settings", false),
		NF(f_SavePacketsToFile, "Save packets to file", "Sniffer::Settings", false)
	{ }

	Config& Config::instance()
	{
		static Config instance;
		return instance;
	}
}
