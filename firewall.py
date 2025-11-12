#!/usr/bin/env python3

import re
import configparser
from netfilterqueue import NetfilterQueue
from scapy.all import IP, TCP, Raw


QUEUE_NUM = 5
RULES_FILE = 'rules.conf'
rules = []
default_action = 'ACCEPT'


def parse_rules(config_file):

    global default_action, rules
    config = configparser.ConfigParser()
    try:
        if not config.read(config_file):
            print(f"Error: could not read rules file {config_file}")
            return
    except Exception as e:
        print(f"Error reading rules: {e}")
        return

    if 'DEFAULT' in config and 'action' in config['DEFAULT']:

        action = config['DEFAULT']['action'].upper()

        if action in ['ACCEPT', 'DROP']:
            default_action = action
            print(f"Default action: {default_action}")

    for section in config.sections():

        if section == 'DEFAULT':
            continue
        
        rule = {'name': section, 'conditions': {}, 'action': 'ACCEPT'}

        if 'action' in config[section]:

            action = config[section]['action'].upper()

            if action in ['ACCEPT', 'DROP']:

                rule['action'] = action

            else:

                print(f"Bad action in rule {section}")
                continue


            for option, value in config[section].items():

                if option != 'action':
                    rule['conditions'][option] = value

            rules.append(rule)

def parse_http_request(payload):

    try:
        http_payload = payload.decode('utf-8', 'ignore')
        lines = http_payload.split('\r\n')
        
        request_line = lines[0]
        match = re.match(r'^(GET|POST|PUT|DELETE|HEAD)\s+([^\s]+)\s+HTTP', request_line)

        if not match:
            return None

        http_method, http_path = match.groups()

        headers = {k.strip().lower(): v.strip() for k, v in (line.split(':', 1) for line in lines[1:] if ':' in line)}
        
        return {
            'method': http_method,
            'path': http_path,
            'headers': headers
        }

    except (UnicodeDecodeError, IndexError):
        return None

def apply_rules(http_data):

    http_method = http_data['method']
    http_path = http_data['path']
    headers = http_data['headers']

    for rule in rules:
        match_all_conditions = True
        

        if not rule['conditions']:
            continue


        for condition, value in rule['conditions'].items():
            match_condition = False
            

            if condition == 'method' and http_method.upper() == value.upper():
                match_condition = True

            elif condition == 'path_regex' and re.search(value, http_path):
                match_condition = True

            elif condition == 'host' and headers.get('host', '') == value:
                match_condition = True

            elif condition == 'user_agent_regex' and re.search(value, headers.get('user-agent', '')):
                match_condition = True

            elif condition == 'content_type' and headers.get('content-type', '') == value:
                match_condition = True

            
            if not match_condition:
                match_all_conditions = False
                break
        
        if match_all_conditions:
            return rule['action'], rule['name']


    return default_action, 'default'

def process_packet(pkt):
    try:

        ip_packet = IP(pkt.get_payload())
        
        if not ip_packet.haslayer(TCP) or not ip_packet.haslayer(Raw) or ip_packet[TCP].dport != 80:
            pkt.accept()
            return


        http_data = parse_http_request(ip_packet[Raw].load)

        if not http_data:
            pkt.accept()
            return
        

        print(f"Packet: {ip_packet.src} -> {ip_packet.dst} ({http_data['method']} {http_data['path']})")

        action, reason = apply_rules(http_data)
        
        print(f"Action: {action} by rule '{reason}'")
        

        if action == 'DROP':
            pkt.drop()
        else:
            pkt.accept()


    except Exception as e:
        print(f"Packet processing error: {e}")
        pkt.accept()


def main():

    print("Firewall starting...")
    parse_rules(RULES_FILE)
    
    nfqueue = NetfilterQueue()
    nfqueue.bind(QUEUE_NUM, process_packet)
    
    try:
        print(f"Listening on queue {QUEUE_NUM}")
        nfqueue.run()
    except KeyboardInterrupt:
        print("\nStopping firewall...")
    except Exception as e:
        print(f"\nFatal error: {e}")
    finally:
        nfqueue.unbind()
        print("Queue unbound. Exiting.")

if __name__ == '__main__':
    main()