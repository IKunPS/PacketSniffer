#pragma once
#include <cheat-base/events/event.hpp>
#include <sniffer/packet/Packet.h>
#include <sniffer/packet/RawPacketData.h>

namespace sniffer::packet
{
	class PacketManager
	{
	public:
		static void Run();

		static const std::list<Packet>& GetPackets();
		static size_t GetPacketCount();

		static const Packet* GetPacket(uint64_t uniqueID);

		static std::vector<Packet*> GetRelatedPackets(const Packet* packetData);
		static std::vector<Packet*> GetRelatedPackets(uint32_t sequenceID);

		static const Packet* GetParentPacket(const Packet* packedPacket);
		static const Packet* GetParentPacket(uint64_t uniqueID);

		static std::vector<const Packet*> GetPacketChildren(const Packet* packedPacket);
		static std::vector<const Packet*> GetPacketChildren(uint64_t uniqueID);

		static const std::list<Packet>& GetFavoritePackets();
		static Packet& EmplaceFavoritePacket(const Packet& packet);
		static void RemoveFavoritePacket(const Packet& packet);
		static void RemoveFavoritePacket(const Packet* packet);
		static void ClearFavoritePackets();

		static bool IsConnected();
		static void SetConnected(bool connected);

		static void Update();
		static void ClearPackets();

		// Push raw data from WebSocket (thread-safe)
		static void PushRawData(RawPacketData&& raw);

	private:
		static void ProcessRawData(RawPacketData&& raw);
		static void ProcessPacket(Packet& packet);
		static void FillRelativities(Packet& packet);

		static void RemoveFavoritePacket(const std::list<Packet>::iterator& it);

		static uint64_t GenerateUniqueID();
		static void CheckSessionUpdate(uint32_t sequenceID);

		static inline uint32_t s_LastSequenceID = 0;
		static inline std::atomic<bool> s_Connected{ false };

		static inline std::map<uint32_t, std::vector<Packet*>> s_RelatedPackets = {};
		static inline std::map<uint64_t, Packet*> s_PacketMap = {};
		static inline std::list<Packet> s_Packets = {};

		static inline config::Field<std::list<Packet>> f_FavoritePackets;

		static inline SafeQueue<RawPacketData> s_ReceiveQueue;

		static inline TEvent<const Packet*, uint64_t> s_PacketReceiveEvent;
		static inline TEvent<> s_NewSessionEvent;

		static inline TEvent<const Packet*> s_FavoritePacketAdded;
		static inline TEvent<const Packet*> s_FavoritePacketPreRemove;

	public:
		static inline IEvent<const Packet*, uint64_t>& PacketReceiveEvent = s_PacketReceiveEvent;
		static inline IEvent<>& NewSessionEvent = s_NewSessionEvent;

		static inline IEvent<const Packet*>& FavoritePacketAdded = s_FavoritePacketAdded;
		static inline IEvent<const Packet*>& FavoritePacketPreRemove = s_FavoritePacketPreRemove;
	};
}
