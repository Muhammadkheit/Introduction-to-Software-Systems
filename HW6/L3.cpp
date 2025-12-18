#include <sstream>
#include <algorithm>
#include <numeric>
#include <cstdint>
#include <vector>
#include <string>
#include <cstdio>

#include "L3.h"
#include "L4.h"

// split on '|'
static std::vector<std::string> split_by_bar(const std::string& s) {
    std::vector<std::string> out;
    std::string cur;
    for (char c : s) {
        if (c == '|') { out.push_back(cur); cur.clear(); }
        else { cur.push_back(c); }
    }
    out.push_back(cur);
    return out;
}

// normalize hex: lowercase, 2-digit, single-space
static std::string normalize_hex_bytes(const std::string& s) {
    std::istringstream iss(s);
    std::string tok, out;
    bool first = true;
    while (iss >> tok) {
        unsigned int v = 0;
        std::istringstream bx(tok);
        bx >> std::hex >> v;
        char buf[4];
        std::snprintf(buf, sizeof(buf), "%02x", (v & 0xFF));
        if (!first) out.push_back(' ');
        out += buf;
        first = false;
    }
    return out;
}

// construct from raw line
l3_packet::l3_packet(const std::string& line) : raw_(line), fields_(split_by_bar(line)) {}

// "x.x.x.x" -> bytes
bool l3_packet::parse_ip(const std::string& s, uint8_t out[common::IP_V4_SIZE]) {
    std::istringstream iss(s);
    std::string part; int idx = 0;
    while (std::getline(iss, part, '.')) {
        if (idx >= common::IP_V4_SIZE) return false;
        int v = std::stoi(part);
        if (v < 0 || v > 255) return false;
        out[idx++] = static_cast<uint8_t>(v);
    }
    return idx == common::IP_V4_SIZE;
}

// decimal u32
uint32_t l3_packet::parse_u32(const std::string& s) { return static_cast<uint32_t>(std::stoul(s)); }

// bytewise IP compare
bool l3_packet::ip_equal(const uint8_t a[common::IP_V4_SIZE],
                         const uint8_t b[common::IP_V4_SIZE]) {
    for (int i = 0; i < common::IP_V4_SIZE; ++i) if (a[i] != b[i]) return false;
    return true;
}

// "AA BB ..." hex -> bytes
bool l3_packet::parse_hex_payload(const std::string& s, std::vector<uint8_t>& out) {
    std::istringstream iss(s);
    std::string byte;
    while (iss >> byte) {
        unsigned int v = 0;
        std::istringstream bx(byte);
        bx >> std::hex >> v;
        out.push_back(static_cast<uint8_t>(v & 0xFF));
    }
    return true;
}

// reference checksum (read-only)
uint64_t l3_packet::compute_l3_checksum(const std::vector<std::string>& f) {
    auto sum_ip = [&](const std::string& ip) {
        uint64_t s = 0; std::istringstream iss(ip); std::string p;
        while (std::getline(iss, p, '.')) s += std::stoul(p);
        return s;
    };
    uint64_t sum = sum_ip(f[0]) + sum_ip(f[1]) + std::stoul(f[2]); // ttl
    // skip f[3] (checksum)
    sum += std::stoul(f[4]) + std::stoul(f[5]) + std::stoul(f[6]); // ports + index
    std::vector<uint8_t> payload;
    parse_hex_payload(f[7], payload);
    for (auto b : payload) sum += b;
    return sum;
}

// sum 4 bytes
static uint32_t sum_bytes_u32(uint32_t v) {
    return (v & 0xFFu) + ((v >> 8) & 0xFFu) + ((v >> 16) & 0xFFu) + ((v >> 24) & 0xFFu);
}

// sum IPv4 octets
static uint32_t sum_ip_octets(const uint8_t ip[common::IP_V4_SIZE]) {
    return uint32_t(ip[0]) + uint32_t(ip[1]) + uint32_t(ip[2]) + uint32_t(ip[3]);
}

// shape/range checks + checksum verify
bool l3_packet::validate_packet(common::open_port_vec /*open_ports*/,
                                uint8_t /*ip*/[common::IP_V4_SIZE],
                                uint8_t /*mask*/,
                                uint8_t /*mac*/[common::MAC_SIZE]) {
    if (fields_.size() != 8) return false;

    // ttl > 0
    uint32_t ttl = parse_u32(fields_[2]);
    if (ttl == 0) return false;

    // parse IPs
    uint8_t sip[common::IP_V4_SIZE]{}, dip[common::IP_V4_SIZE]{};
    if (!parse_ip(fields_[0], sip) || !parse_ip(fields_[1], dip)) return false;

    // ranges
    unsigned long sport_ul = std::stoul(fields_[4]);
    unsigned long dport_ul = std::stoul(fields_[5]);
    unsigned long index_ul = std::stoul(fields_[6]);
    if (sport_ul > 65535ul || dport_ul > 65535ul || index_ul > 63ul) return false;

    // checksum over fields except cs
    uint64_t sum = 0;

    for (int i = 0; i < common::IP_V4_SIZE; ++i) sum += sip[i];
    for (int i = 0; i < common::IP_V4_SIZE; ++i) sum += dip[i];

    sum += sum_bytes_u32(ttl);

    uint32_t sport = static_cast<uint32_t>(sport_ul);
    uint32_t dport = static_cast<uint32_t>(dport_ul);
    uint32_t index = static_cast<uint32_t>(index_ul);

    sum += (sport & 0xFFu) + ((sport >> 8) & 0xFFu);
    sum += (dport & 0xFFu) + ((dport >> 8) & 0xFFu);
    sum += sum_bytes_u32(index);

    std::vector<uint8_t> payload;
    parse_hex_payload(fields_[7], payload);
    for (uint8_t b : payload) sum += b;

    uint32_t given_cs = parse_u32(fields_[3]);
    if (sum != given_cs) return false;

    return true;
}

// route or hand to L4; update TTL/CS as needed
bool l3_packet::proccess_packet(common::open_port_vec &open_ports,
                                uint8_t ip[common::IP_V4_SIZE],
                                uint8_t mask,
                                common::memory_dest &dst) {
    // parse IPs
    uint8_t sip[common::IP_V4_SIZE]{}, dip[common::IP_V4_SIZE]{};
    if (!parse_ip(fields_[0], sip) || !parse_ip(fields_[1], dip)) return false;

    // local-subnet helper
    auto to_u32 = [](const uint8_t b[common::IP_V4_SIZE]) {
        return (uint32_t(b[0])<<24) | (uint32_t(b[1])<<16) | (uint32_t(b[2])<<8) | uint32_t(b[3]);
    };
    auto is_local = [&](const uint8_t other[common::IP_V4_SIZE]) {
        uint32_t nic = to_u32(ip), oth = to_u32(other);
        if (mask == 32) return nic == oth;   // /32 exact
        if (mask == 0)  return false;        // /0 never local
        uint32_t m = (~0u) << (32 - mask);
        return (nic & m) == (oth & m);
    };

    // NIC IP → DRAM via L4 
    if (ip_equal(dip, ip)) {
        std::string l4line = fields_[4] + "|" + fields_[5] + "|" + fields_[6] + "|" + fields_[7];
        l4_packet seg(l4line);
        uint8_t dummy_mac[common::MAC_SIZE]{};
        if (!seg.validate_packet(open_ports, ip, mask, dummy_mac)) return false;
        common::memory_dest inner_dst;
        if (!seg.proccess_packet(open_ports, ip, mask, inner_dst)) return false;
        dst = inner_dst; // LOCAL_DRAM
        return true;
    }

    // forwarding decisions
    bool src_local = is_local(sip);
    bool dst_local = is_local(dip);

    // drop local→local
    if (src_local && dst_local) {
        return false;
    }

    // ttl > 1 to forward
    uint32_t ttl = parse_u32(fields_[2]);
    if (ttl <= 1u) {
        return false;
    }

    // checksum delta from TTL-1
    uint32_t oldcs = parse_u32(fields_[3]);
    int32_t  delta_ttl = int32_t(sum_bytes_u32(ttl - 1u)) - int32_t(sum_bytes_u32(ttl));

    std::vector<std::string> f = fields_; // copy
    f[2] = std::to_string(ttl - 1u);      // TTL-1

    if (src_local && !dst_local) {
        // local → external (TQ): rewrite src IP, adjust CS, normalize payload
        uint32_t oldsrcsum = sum_ip_octets(sip);
        uint32_t nicsum    = sum_ip_octets(ip);
        uint32_t newcs     = static_cast<uint32_t>( int64_t(oldcs)
                                 + int64_t(delta_ttl)
                                 - int64_t(oldsrcsum)
                                 + int64_t(nicsum) );
        f[0] = std::to_string(ip[0]) + "." + std::to_string(ip[1]) + "." +
               std::to_string(ip[2]) + "." + std::to_string(ip[3]);
        f[3] = std::to_string(newcs);
        f[7] = normalize_hex_bytes(f[7]);   // TQ payload style

        raw_ = f[0] + "|" + f[1] + "|" + f[2] + "|" + f[3] + "|" +
               f[4] + "|" + f[5] + "|" + f[6] + "|" + f[7];
        dst = common::TQ;
        return true;
    }

    if (!src_local && !dst_local) {
        // external → external (transit): TTL-1 + CS delta, normalize payload
        uint32_t newcs = static_cast<uint32_t>(int64_t(oldcs) + int64_t(delta_ttl));
        f[3] = std::to_string(newcs);
        f[7] = normalize_hex_bytes(f[7]);   // TQ payload style

        raw_ = f[0] + "|" + f[1] + "|" + f[2] + "|" + f[3] + "|" +
               f[4] + "|" + f[5] + "|" + f[6] + "|" + f[7];
        dst = common::TQ;
        return true;
    }

    // external → local : RQ (TTL-1 + CS delta; keep payload as-is)
    {
        uint32_t newcs = static_cast<uint32_t>(int64_t(oldcs) + int64_t(delta_ttl));
        f[3] = std::to_string(newcs);

        raw_ = f[0] + "|" + f[1] + "|" + f[2] + "|" + f[3] + "|" +
               f[4] + "|" + f[5] + "|" + f[6] + "|" + f[7];
        dst = common::RQ;
        return true;
    }
}

// emit final L3 line
bool l3_packet::as_string(std::string &packet) {
    packet = raw_;
    return true;
}
