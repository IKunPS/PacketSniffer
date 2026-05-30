#include "pch.h"
#include "PacketManager.h"
#include <sniffer/Config.h>
#include <sniffer/filter/FilterManager.h>

namespace sniffer::packet
{
	void PacketManager::Run()
	{
		auto& config = sniffer::Config::instance();

		f_FavoritePackets = config::CreateField<decltype(f_FavoritePackets)::_ValueType>("FavoritePackets",
			"favorite_packets", "sniffer::manager", false,
			decltype(f_FavoritePackets)::_ValueType{});
	}

	void PacketManager::ClearPackets()
	{
		s_PacketMap.clear();
		s_RelatedPackets.clear();
		s_Packets.clear();
	}

	std::list<Packet> const& PacketManager::GetPackets()
	{
		return s_Packets;
	}

	size_t PacketManager::GetPacketCount()
	{
		return s_Packets.size();
	}

	std::vector<Packet*> PacketManager::GetRelatedPackets(uint32_t sequenceID)
	{
		auto it = s_RelatedPackets.find(sequenceID);
		if (it == s_RelatedPackets.end())
			return {};
		return it->second;
	}

	std::vector<Packet*> PacketManager::GetRelatedPackets(const Packet* packet)
	{
		if (!packet->head().has("client_sequence_id"))
			return {};

		auto& client_sequence_id_value = packet->head().field_at("client_sequence_id").value();
		if (!client_sequence_id_value.is_unsigned32())
			return {};

		auto& clientSeqID = client_sequence_id_value.to_unsigned32();
		return GetRelatedPackets(clientSeqID);
	}

	const Packet* PacketManager::GetPacket(uint64_t uniqueID)
	{
		if (s_PacketMap.count(uniqueID) == 0)
			return nullptr;
		return s_PacketMap[uniqueID];
	}

	void PacketManager::FillRelativities(Packet& packet)
	{
		if (packet.content().has_flag(ProtoMessage::Flag::IsUnpacked))
			return;

		if (!packet.head().has("client_sequence_id"))
			return;

		auto& client_sequence_id_value = packet.head().field_at("client_sequence_id").value();
		if (!client_sequence_id_value.is_unsigned32())
			return;

		auto& client_sequence_id = client_sequence_id_value.to_unsigned32();
		if (client_sequence_id == 0)
			return;

		CheckSessionUpdate(client_sequence_id);
		s_RelatedPackets[client_sequence_id].push_back(&packet);
	}

	void PacketManager::SetConnected(bool connected)
	{
		s_Connected.store(connected);
	}

	bool PacketManager::IsConnected()
	{
		return s_Connected.load();
	}

	void PacketManager::PushRawData(RawPacketData&& raw)
	{
		s_ReceiveQueue.push(std::move(raw));
	}

	void PacketManager::Update()
	{
		while (s_ReceiveQueue.size() > 0)
		{
			auto rawData = s_ReceiveQueue.pop();
			if (rawData)
				ProcessRawData(std::move(*rawData));
		}
	}

	void PacketManager::ProcessRawData(RawPacketData&& raw)
	{
		auto& config = Config::instance();

		ProtoMessage content;
		if (!raw.content.empty())
		{
			std::string jsonStr(raw.content.begin(), raw.content.end());
			content = ParseJsonToProtoMessage(jsonStr, raw.packetName);
		}
		else
		{
			content.set_type(raw.packetName);
		}

		auto newPacket = Packet(std::move(raw), std::move(content), ProtoMessage(), GenerateUniqueID());

		if (config.f_PacketLevelFilter)
		{
			if (!filter::FilterManager::Execute(newPacket))
				return;
		}
		else if (config.f_PassThroughMode)
		{
			filter::FilterManager::Execute(newPacket);
			return;
		}

		auto& newPacketRef = s_Packets.emplace_back(std::move(newPacket));
		ProcessPacket(newPacketRef);
	}

	void PacketManager::ProcessPacket(Packet& packet)
	{
		s_PacketMap[packet.uid()] = &packet;
		FillRelativities(packet);
		s_PacketReceiveEvent(&packet, 0);
	}

	uint64_t PacketManager::GenerateUniqueID()
	{
		static uint64_t sequence_global_id = 0;
		sequence_global_id += 1;
		return sequence_global_id;
	}

	std::vector<const Packet*> PacketManager::GetPacketChildren(const Packet* packedPacket)
	{
		return GetPacketChildren(packedPacket->uid());
	}

	std::vector<const Packet*> PacketManager::GetPacketChildren(uint64_t uniqueID)
	{
		return {};
	}

	const sniffer::packet::Packet* PacketManager::GetParentPacket(uint64_t uniqueID)
	{
		return nullptr;
	}

	const sniffer::packet::Packet* PacketManager::GetParentPacket(const Packet* packedPacket)
	{
		return GetParentPacket(packedPacket->uid());
	}

	const std::list<sniffer::packet::Packet>& PacketManager::GetFavoritePackets()
	{
		return f_FavoritePackets.value();
	}

	Packet& PacketManager::EmplaceFavoritePacket(const Packet& packet)
	{
		auto& newElement = f_FavoritePackets.value().emplace_back(packet);
		f_FavoritePackets.FireChanged();
		s_FavoritePacketAdded(&newElement);
		return newElement;
	}

	void PacketManager::RemoveFavoritePacket(const Packet& packet)
	{
		auto it = std::find_if(f_FavoritePackets.value().begin(), f_FavoritePackets.value().end(),
			[&packet](const Packet& element) { return packet == element; });
		RemoveFavoritePacket(it);
	}

	void PacketManager::RemoveFavoritePacket(const Packet* packet)
	{
		auto it = std::find_if(f_FavoritePackets.value().begin(), f_FavoritePackets.value().end(),
			[packet](const Packet& element) { return packet == &element; });
		RemoveFavoritePacket(it);
	}

	void PacketManager::RemoveFavoritePacket(const std::list<Packet>::iterator& it)
	{
		if (it == f_FavoritePackets.value().end())
			return;

		s_FavoritePacketPreRemove(&*it);
		f_FavoritePackets.value().erase(it);
		f_FavoritePackets.FireChanged();
	}

	void PacketManager::ClearFavoritePackets()
	{
		for (auto& packet : f_FavoritePackets.value())
			s_FavoritePacketPreRemove(&packet);

		f_FavoritePackets.value().clear();
		f_FavoritePackets.FireChanged();
	}

	void PacketManager::CheckSessionUpdate(uint32_t sequenceID)
	{
		if (s_LastSequenceID <= sequenceID + 100)
		{
			s_LastSequenceID = s_LastSequenceID > sequenceID ? s_LastSequenceID : sequenceID;
			return;
		}

		s_RelatedPackets.clear();
		s_LastSequenceID = sequenceID;
	}
}
