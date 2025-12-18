#ifndef L3
#define L3

#include <string>
#include <vector>
#include <cstdint>
#include "common.hpp"
#include "packets.hpp"

class l3_packet : public generic_packet {
public:
    explicit l3_packet(const std::string& line);
    virtual ~l3_packet() {}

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

    static bool parse_ip(const std::string& s, uint8_t out[common::IP_V4_SIZE]);
    static uint32_t parse_u32(const std::string& s);
    static bool parse_hex_payload(const std::string& s, std::vector<uint8_t>& out);
    static uint64_t compute_l3_checksum(const std::vector<std::string>& fields);
    static bool ip_equal(const uint8_t a[common::IP_V4_SIZE], const uint8_t b[common::IP_V4_SIZE]);
};

#endif 
