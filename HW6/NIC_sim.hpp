#ifndef NIC_SIM_H
#define NIC_SIM_H

#include <vector>
#include <string>
#include <cstdint>

#include "common.hpp"
#include "packets.hpp"

class nic_sim {
public:
    explicit nic_sim(const std::string& param_file);

    
    void nic_flow(const std::string& packet_file);

    
    void nic_print_results() const;

    
    generic_packet* packet_factory(const std::string& line);

    
    common::open_port_vec open_ports;   
    std::vector<std::string> rq;        
    std::vector<std::string> tq;        

    
    uint8_t ip[common::IP_V4_SIZE]{};   
    uint8_t mac[common::MAC_SIZE]{};    
    uint8_t mask = 0;                   

    
    bool is_ip_in_local_net(const uint8_t ip_bytes[common::IP_V4_SIZE]) const;
    std::string ip_to_string(const uint8_t ip_bytes[common::IP_V4_SIZE]) const;
    std::string mac_to_string(const uint8_t mac_bytes[common::MAC_SIZE]) const;

private:
    
    void load_params(const std::string& param_file);
};

#endif 
