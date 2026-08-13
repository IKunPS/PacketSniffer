#include "pch.h"
#include "PacketDumper.h"

namespace sniffer::packet
{
	static constexpr const char* kDumpFileName = "packets.jsonl";

	static std::filesystem::path GetApplicationDirectory()
	{
		std::vector<wchar_t> buffer(260);
		for (;;)
		{
			DWORD length = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
			if (length == 0)
				return {};

			// A return value equal to the buffer size indicates that the path may
			// have been truncated. Retry with a larger buffer before using it.
			if (length < buffer.size() - 1)
				return std::filesystem::path(std::wstring(buffer.data(), length)).parent_path();

			buffer.resize(buffer.size() * 2);
		}
	}

	static std::filesystem::path GetDumpPath()
	{
		auto applicationDirectory = GetApplicationDirectory();
		return applicationDirectory.empty() ? std::filesystem::path(kDumpFileName)
			: applicationDirectory / kDumpFileName;
	}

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
			auto dumpPath = GetDumpPath();
			m_File.open(dumpPath, std::ios::out | std::ios::app);
			if (!m_File.is_open())
			{
				LOG_ERROR("PacketDumper: failed to open %s", dumpPath.string().c_str());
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
