#ifndef L4
#define L4

#include <string>
#include <vector>
#include <cstdint>
#include "common.hpp"
#include "packets.hpp"

class l4_packet : public generic_packet {
public:
    explicit l4_packet(const std::string& line);
    virtual ~l4_packet() {}

    bool validate_packet(common::open_port_vec open_ports,
                         uint8_t ip[common::IP_V4_SIZE],
                         uint8_t mask,
                         uint8_t mac[common::MAC_SIZE]) override;

    bool proccess_packet(common::open_port_vec &open_ports,
                         uint8_t ip[common::IP_V4_SIZE],
                         uint8_t mask,
                         common::memory_dest &dst) override;

    bool as_string(std::string &packet) override;

private:
    std::string raw_;
    std::vector<std::string> fields_;

    static uint32_t parse_u32(const std::string& s);
    static bool parse_hex_payload(const std::string& s, std::vector<uint8_t>& out);
};

#endif 
