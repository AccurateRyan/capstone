#!/usr/bin/env python3
from mininet.net import Mininet
from mininet.node import OVSSwitch
from mininet.cli import CLI
from mininet.log import setLogLevel

def create_honeypot_topo():
    # Instantiate Mininet with no external controller process required
    net = Mininet(switch=OVSSwitch, controller=None)

    print("[*] Adding OVS switch (Standalone Mode)...")
    s1 = net.addSwitch('s1', protocols='OpenFlow13')

    print("[*] Adding attacker and honeypot nodes...")
    attacker = net.addHost('h1', ip='10.0.0.10/24')
    honeypot = net.addHost('h2', ip='10.0.0.100/24')

    print("[*] Linking nodes to OVS switch...")
    net.addLink(attacker, s1)
    net.addLink(honeypot, s1)

    net.start()
    print("[*] Mininet topology active. Entering CLI...")
    CLI(net)
    net.stop()

if __name__ == '__main__':
    setLogLevel('info')
    create_honeypot_topo()
