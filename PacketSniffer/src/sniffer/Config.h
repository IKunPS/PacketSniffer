#pragma once

namespace sniffer
{
	class Config
	{
	public:
		static Config& instance();

		config::Field<bool> f_Fullscreen;
		config::Field<std::string> f_Language;
		config::Field<bool> f_ScrollFollowing;
		config::Field<bool> f_PacketLevelFilter;
		config::Field<bool> f_PassThroughMode;
		config::Field<bool> f_SavePacketsToFile;

	private:
		Config();

	public:
		Config(Config&) = delete;
		Config(Config&&) = delete;

		void operator=(Config&) = delete;
		void operator=(Config&&) = delete;
	};
}
