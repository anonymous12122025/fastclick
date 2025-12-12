define($mymac );
define($dstmac );
define($myport );
define($dport );

FromDPDKDevice(0)
-> t :: Tee();

elementclass MCEncap() { $ip |
 [0]    -> EtherEncap(SRC $mymac, DST $dstmac, ETHERTYPE 0x0800)
        -> UDPIPEncap(SRC $myip, SPORT $myport, DST $ip, DPORT $dport)
        -> ResetIPChecksum(L4 true)
}

td :: ToDPDKDevice(0);

t[0]  -> MCEncap(10.0.100.1) -> td ;
