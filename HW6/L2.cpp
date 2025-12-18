#include <sstream>
#include <algorithm>
#include <numeric>
#include <cstdint>
#include <vector>
#include <string>

#include "L2.h"
#include "L3.h"

using common::IP_V4_SIZE;
using common::MAC_SIZE;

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

// construct from raw line
l2_packet::l2_packet(const std::string& line)
    : raw_(line), fields_(split_by_bar(line)) {}

// "aa:bb:cc:dd:ee:ff" -> bytes
bool l2_packet::parse_mac(const std::string& s, uint8_t out[MAC_SIZE]) {
    std::istringstream iss(s);
    std::string byte;
    int idx = 0;
    while (std::getline(iss, byte, ':')) {
        if (idx >= MAC_SIZE) return false;
        if (byte.empty() || byte.size() > 2) return false;
        unsigned int v = 0;
        std::istringstream bx(byte);
        bx >> std::hex >> v;
        out[idx++] = static_cast<uint8_t>(v & 0xFF);
    }
    return idx == MAC_SIZE;
}

// "x.x.x.x" -> bytes
bool l2_packet::parse_ip(const std::string& s, uint8_t out[IP_V4_SIZE]) {
    std::istringstream iss(s);
    std::string part;
    int idx = 0;
    while (std::getline(iss, part, '.')) {
        if (idx >= IP_V4_SIZE) return false;
        int v = std::stoi(part);
        if (v < 0 || v > 255) return false;
        out[idx++] = static_cast<uint8_t>(v);
    }
    return idx == IP_V4_SIZE;
}

// decimal u32
uint32_t l2_packet::parse_u32(const std::string& s) {
    return static_cast<uint32_t>(std::stoul(s));
}

// "AA BB CC ..." (hex) -> bytes
bool l2_packet::parse_hex_payload(const std::string& s, std::vector<uint8_t>& out) {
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

// sum bytes of u16/u32
static inline uint32_t sum_bytes_u16(uint16_t v) {
    return static_cast<uint32_t>((v & 0xFFu) + ((v >> 8) & 0xFFu));
}
static inline uint32_t sum_bytes_u32(uint32_t v) {
    return static_cast<uint32_t>((v & 0xFFu) + ((v >> 8) & 0xFFu) +
                                 ((v >> 16) & 0xFFu) + ((v >> 24) & 0xFFu));
}


uint64_t l2_packet::sum_bytes_for_l2_checksum_excluding_last(const std::vector<std::string>&) {
    return 0;
}

// basic L2 checks + checksum; cache fields [2..9] for L3
bool l2_packet::validate_packet(common::open_port_vec /*open_ports*/,
                                uint8_t /*ip*/[common::IP_V4_SIZE],
                                uint8_t /*mask*/,
                                uint8_t mac[common::MAC_SIZE]) {
    if (fields_.size() < 11) return false;

    // MACs
    uint8_t src_mac[MAC_SIZE]{}, dst_mac[MAC_SIZE]{};
    if (!parse_mac(fields_[0], src_mac)) return false;
    if (!parse_mac(fields_[1], dst_mac)) return false;

    // dst == us OR broadcast
    bool is_for_us = true;
    for (int i = 0; i < MAC_SIZE; ++i) {
        if (dst_mac[i] != mac[i]) { is_for_us = false; break; }
    }
    bool is_broadcast = true;
    for (int i = 0; i < MAC_SIZE; ++i) {
        if (dst_mac[i] != 0xFF) { is_broadcast = false; break; }
    }
    if (!(is_for_us || is_broadcast)) return false;

    // checksum over fields 0..9
    uint64_t sum = 0;

    for (int i = 0; i < MAC_SIZE; ++i) sum += src_mac[i];
    for (int i = 0; i < MAC_SIZE; ++i) sum += dst_mac[i];

    uint8_t sip[IP_V4_SIZE]{}, dip[IP_V4_SIZE]{};
    if (!parse_ip(fields_[2], sip)) return false;
    if (!parse_ip(fields_[3], dip)) return false;
    for (int i = 0; i < IP_V4_SIZE; ++i) sum += sip[i];
    for (int i = 0; i < IP_V4_SIZE; ++i) sum += dip[i];

    uint32_t ttl  = parse_u32(fields_[4]); sum += sum_bytes_u32(ttl);
    uint32_t l3cs = parse_u32(fields_[5]); sum += sum_bytes_u32(l3cs);

    uint16_t sport = static_cast<uint16_t>(parse_u32(fields_[6])); sum += sum_bytes_u16(sport);
    uint16_t dport = static_cast<uint16_t>(parse_u32(fields_[7])); sum += sum_bytes_u16(dport);
    uint32_t index = parse_u32(fields_[8]);                        sum += sum_bytes_u32(index);

    std::vector<uint8_t> payload;
    parse_hex_payload(fields_[9], payload);
    for (uint8_t b : payload) sum += b;

    uint32_t l2cs_field = parse_u32(fields_[10]);
    if (sum != static_cast<uint64_t>(l2cs_field)) return false;

    // cache L3 slice
    l3line_cached_.clear();
    for (size_t i = 2; i <= 9; ++i) {
        if (i > 2) l3line_cached_.push_back('|');
        l3line_cached_ += fields_[i];
    }
    return true;
}

// delegate to L3 and update cache
bool l2_packet::proccess_packet(common::open_port_vec &open_ports,
                                uint8_t ip[common::IP_V4_SIZE],
                                uint8_t mask,
                                common::memory_dest &dst) {
    l3_packet inner(l3line_cached_);
    uint8_t dummy_mac[common::MAC_SIZE]{};
    if (!inner.validate_packet(open_ports, ip, mask, dummy_mac)) return false;
    bool ok = inner.proccess_packet(open_ports, ip, mask, dst);
    if (ok) {
        std::string tmp;
        inner.as_string(tmp);
        l3line_cached_ = tmp;
    }
    return ok;
}

// return final L3 string
bool l2_packet::as_string(std::string &packet) {
    packet = l3line_cached_;
    return true;
}
