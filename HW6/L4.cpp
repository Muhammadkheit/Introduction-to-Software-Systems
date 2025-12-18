#include <sstream>
#include <algorithm>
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

// construct from raw line
l4_packet::l4_packet(const std::string& line) : raw_(line), fields_(split_by_bar(line)) {}

// decimal u32
uint32_t l4_packet::parse_u32(const std::string& s) { return static_cast<uint32_t>(std::stoul(s)); }

// "AA BB ..." hex -> bytes
bool l4_packet::parse_hex_payload(const std::string& s, std::vector<uint8_t>& out) {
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

// shape/range check
bool l4_packet::validate_packet(common::open_port_vec /*open_ports*/,
                                uint8_t /*ip*/[common::IP_V4_SIZE],
                                uint8_t /*mask*/,
                                uint8_t /*mac*/[common::MAC_SIZE]) {
    if (fields_.size() != 4) return false;
    uint32_t idx = parse_u32(fields_[2]);
    return idx < 64;
}

// write payload into connection buffer
bool l4_packet::proccess_packet(common::open_port_vec &open_ports,
                                uint8_t /*ip*/[common::IP_V4_SIZE],
                                uint8_t /*mask*/,
                                common::memory_dest &dst) {
    if (fields_.size() != 4) return false;

    uint16_t src  = static_cast<uint16_t>(parse_u32(fields_[0]));
    uint16_t dstp = static_cast<uint16_t>(parse_u32(fields_[1]));
    uint32_t idx  = parse_u32(fields_[2]);

    auto it = std::find_if(open_ports.begin(), open_ports.end(), [&](const common::open_port& op) {
        return op.src_prt == src && op.dst_prt == dstp;
    });
    if (it == open_ports.end()) return false;

    std::vector<uint8_t> payload;
    parse_hex_payload(fields_[3], payload);
    for (size_t i = 0; i < payload.size(); ++i) {
        size_t pos = idx + i;
        if (pos >= sizeof(it->data)) break; // stop if out-of-bounds
        it->data[pos] = static_cast<char>(payload[i]);
    }

    dst = common::LOCAL_DRAM;
    return true;
}

// emit final L4 line
bool l4_packet::as_string(std::string &packet) {
    packet = raw_;
    return true;
}
