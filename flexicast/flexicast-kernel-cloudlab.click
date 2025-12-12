/*
FlexiCast proxy for 2 clients and 2 ports.
It is not necessary that each clients has a dedicated port. Routing is decoupled from clients.

When changeing the config for real devices, look for TODO

This was the routing table for the example :
11.0.0.1 via 11.1.1.1 dev veth-0-1-1 // To source
11.0.2.1 via 11.1.6.2 dev veth-1-2-0 // To client 1
11.0.3.1 via 11.1.7.2 dev veth-1-3-0 // To client 2
11.1.1.0/30 dev veth-0-1-1 proto kernel scope link src 11.1.1.2
11.1.6.0/30 dev veth-1-2-0 proto kernel scope link src 11.1.6.1
11.1.7.0/30 dev veth-1-3-0 proto kernel scope link src 11.1.7.1
*/

define($print true); //Print all in packets
define($multicast 1);

//TODO : set the source IF name
//define($srcif enp65s0f0); //Device for source
define($srcif 0000:41:00.0);
define($srcifip 10.10.2.1);
//define($dstif enp65s0f1);
define($dstif 0000:41:00.1);
define($dstifip 10.10.1.2)
define($proxyip 10.10.2.1);
define($proxyport 4433);
define($nb_clients 1)


// q :: Queue -> ToDevice($srcif);
//fdsource :: FromDevice($srcif, SNIFFER false, PROMISC false);

q :: Print("TO SOURCE", -1, ACTIVE $print) ->  ToDPDKDevice($srcif);
fdsource:: FromDPDKDevice($srcif, IPCO true, TCO true, UCO true);

//TODO : Set the route to each client ports
router :: LinearIPLookup(
                      $proxyip/32 2,
                      10.10.1.0/24 1,
                      10.10.2.0/24 0,
                      );

fdsource
    -> Print("FROM SERVER", ACTIVE $print)
    -> c :: Classifier(12/0806 20/0001, 12/0806 20/0002, 12/0800, -);


a :: ARPQuerier($srcifip, MACDEV fdsource);
a -> q;

    c[0] -> ARPResponder($srcifip/24 fdsource) -> q;
    c[1] -> [1]a;


c[3] -> Print("Unknown protocol from $source") -> Discard;
c[2]
    -> Strip(14)
    -> CheckIPHeader(CHECKSUM false)
    -> IPPrint("IN-server", ACTIVE $print)
    -> router;

elementclass OutIO { $dev, $ip |
    //fd :: FromDevice($dev, SNIFFER false, PROMISC false)
    fd:: FromDPDKDevice($dev, IPCO true, TCO true, UCO true)
    -> Print("IN from client", 128, ACTIVE $print)

    -> c :: Classifier(12/0806 20/0001, 12/0806 20/0002, 12/0800, -);

    //q :: Queue -> Print("OUT client", ACTIVE $print) -> ToDevice($dev);
    q :: Print("OUT client", -1, ACTIVE $print) -> ToDPDKDevice($dev);
    a :: ARPQuerier($ip, MACDEV fd);

    c[0] -> ARPResponder($ip/24 fd) -> q;
    c[1] -> [1]a;
    c[2]
          -> Strip(14) 
          -> CheckIPHeader(CHECKSUM false)
         -> IPPrint("IP from client", ACTIVE $print)
         -> output;
    c[3] -> Print("UNKNOWN traffic from $dev", ACTIVE $print) -> Discard;
    a[0] -> q;

    input[0]
//        -> ResetIPChecksum(L4 true)
        -> a;
    input[1] -> a;
}

elementclass MyFlexiCast { $client | 
    -> IPPrint("FlexiCast", ACTIVE $print)
//    -> StoreIPAddress(ADDR $proxyip, OFFSET src)
    -> StoreIPAddress(ADDR $client, OFFSET dst)
    -> SetIPAddress($client)
    -> IPPrint("AfterFC", ACTIVE $print)
    ->
}

//Local traffic : either proxy, either we deliver
router[2] 
    -> ipc :: IPClassifier(udp &&  dst port $proxyport, icmp echo, -)
    -> Switch($multicast)[0-1] => {
        input
        -> Discard; Idle -> output;
        input[1] -> [0]output;
    }
    -> dup :: Tee;
    
    avgmc :: AverageCounterIMP()
    -> clientio :: OutIO($dstif, $dstifip);

ipc[1] -> ICMPPingResponder -> router;

//Traffic from client, simply route
clientio -> router;

ipc[2] -> IPPrint("Bypass traffic", ACTIVE $print) -> Discard; // ToHost(click);

//Traffic towards source
router[0] -> IPPrint("Traffic to source", ACTIVE $print) -> a;

//Traffic toward clients
router[1] -> udpc :: IPClassifier(udp, -)
        -> IPPrint("Unicast", ACTIVE $print) ->  avguc :: AverageCounterIMP  -> [1]clientio;

        udpc[1] -> IPPrint("non-udp") -> [1] clientio;

//FromHost(click)

Idle -> Print("Unexpected traffic from host") -> Discard;

HTTPServer(PORT 8080);

Script(TYPE ACTIVE,
        set t $(now),
        print "$t-RESULT-MC-RATE "$(avgmc.link_rate),
        print "$t-RESULT-UC-RATE "$(avguc.link_rate),
        print "$t-RESULT-PROXY-CPUSUM "$(add $(load)),
        write avgmc.reset_now,
        write avguc.reset_now,
        wait 1s,
        loop);

DriverManager(
    print "EVENT PROXY_READY",
    wait,
    print "RESULT-PROXY-DROPPED "$(add $(fdsource.hw_dropped) $(clientio/fd.hw_dropped))
    )

//For each clients:
dup[0] -> MyFlexiCast(10.10.1.102) -> avgmc;

//$(( ["  dup[%d]  -> FlexiCast(10.10.1.%d) -> avgmc;" % (i,i+102) for i in $  ] ))

