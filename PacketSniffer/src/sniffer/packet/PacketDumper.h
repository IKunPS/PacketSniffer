#pragma once
#include <cstdint>
#include <string>
#include <fstream>
#include <mutex>

namespace sniffer::packet
{
	class PacketDumper
	{
	public:
		static PacketDumper& instance();

		void Dump(uint64_t time, const std::string& source, uint16_t packetId,
			const std::string& packetName, uint32_t length, const std::string& data);

		void Close();

	private:
		PacketDumper() = default;
		~PacketDumper();

		bool m_Open = false;
		std::ofstream m_File;
		std::mutex m_Mutex;

	public:
		PacketDumper(const PacketDumper&) = delete;
		void operator=(const PacketDumper&) = delete;
	};
}
