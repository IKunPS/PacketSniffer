#include "pch.h"
#include "PacketDumper.h"

namespace sniffer::packet
{
	static constexpr const char* kDumpFileName = "packets.jsonl";

	PacketDumper& PacketDumper::instance()
	{
		static PacketDumper instance;
		return instance;
	}

	PacketDumper::~PacketDumper()
	{
		Close();
	}

	void PacketDumper::Close()
	{
		std::lock_guard<std::mutex> lock(m_Mutex);
		if (m_Open)
		{
			m_File.close();
			m_Open = false;
		}
	}

	void PacketDumper::Dump(uint64_t time, const std::string& source, uint16_t packetId,
		const std::string& packetName, uint32_t length, const std::string& data)
	{
		std::lock_guard<std::mutex> lock(m_Mutex);

		if (!m_Open)
		{
			m_File.open(kDumpFileName, std::ios::out | std::ios::app);
			if (!m_File.is_open())
			{
				LOG_ERROR("PacketDumper: failed to open %s", kDumpFileName);
				return;
			}
			m_Open = true;
		}

		nlohmann::ordered_json record;
		record["time"] = time;
		record["source"] = source;
		record["packetId"] = packetId;
		record["packetName"] = packetName;
		record["length"] = length;

		try
		{
			record["data"] = nlohmann::ordered_json::parse(data);
		}
		catch (const std::exception&)
		{
			record["data"] = data;
		}

		m_File << record.dump(2) << "\n\n";
		m_File.flush();
	}
}
