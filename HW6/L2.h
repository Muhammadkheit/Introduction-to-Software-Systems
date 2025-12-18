#ifndef L2
#define L2

#include <string>
#include <vector>
#include <cstdint>
#include "common.hpp"
#include "packets.hpp"

class l2_packet : public generic_packet {
public:
    explicit l2_packet(const std::string& line);
    virtual ~l2_packet() {}

    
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
    std::string l3line_cached_; 

    
    static bool parse_mac(const std::string& s, uint8_t out[common::MAC_SIZE]);
    static bool parse_ip(const std::string& s, uint8_t out[common::IP_V4_SIZE]);
    static uint32_t parse_u32(const std::string& s);
    static bool parse_hex_payload(const std::string& s, std::vector<uint8_t>& out);
    static uint64_t sum_bytes_for_l2_checksum_excluding_last(const std::vector<std::string>& fields);
};

#endif 
