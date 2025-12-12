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

//TODO : set the source IF name
define($source veth-0-1-1); //Device for source
define($proxyip 11.0.1.1);

fdsource :: FromDevice($source, SNIFFER false, PROMISC true) // 11.1.1.2/30


//TODO : Set the route to each client ports
out :: LinearIPLookup(11.1.6.0/24 0,
                      11.0.2.1/32 11.1.6.2 0, //If third argument, it's "via"
                      11.1.7.0/24 1,
                      11.0.3.1/32 11.1.7.2 1,
                      );

fdsource
    -> c :: Classifier(12/0806 20/0001, 12/0806 20/0002, 12/0800, -);

c[0] -> Discard;
c[1] -> Discard;
c[3] -> Print("Unknown protocol from $source") -> Discard;
c[2]
    -> Strip(14)
    -> CheckIPHeader(CHECKSUM false)
    -> IPPrint("IN-$source", ACTIVE $print)
    -> StoreIPAddress(ADDR $proxyip, OFFSET src)
    -> t :: Tee;

elementclass OutIO { $dev, $ip |
    fd :: FromDevice($dev, SNIFFER false, PROMISC true)
    -> Print("IN-$dev", ACTIVE $print)

    -> c :: Classifier(12/0806 20/0001, 12/0806 20/0002, 12/0800, -);

    q :: Queue -> ToDevice($dev);

    a :: ARPQuerier($ip, MACDEV fd);

    c[0] -> ARPResponder($ip/24 fd) -> q;
    c[1] -> [1]a;
    c[2] -> MarkIPHeader(14)
         -> IPPrint("IP from client")
         -> [0]a;
    c[3] -> Print("UNKNOWN traffic from $dev") -> Discard;
    a[0] -> q;

    input[0]
        -> ResetIPChecksum(L4 true)
        -> a;
}

elementclass FlexiCast { $client | 
    
    -> StoreIPAddress(ADDR $client, OFFSET dst)
    -> SetIPAddress($client)
    ->
}

//TODO : list all clients
t[0] -> FlexiCast(11.0.2.1) -> [0]out;
t[1] -> FlexiCast(11.0.3.1) -> [0]out;

//TODO : list each ports and their IP range 
out[0] -> OutIO(veth-1-2-0, 11.1.6.1);
out[1] -> OutIO(veth-1-3-0, 11.1.7.1);
