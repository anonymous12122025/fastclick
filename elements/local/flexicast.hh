#ifndef CLICK_FlexiCast_HH
#define CLICK_FlexiCast_HH

#define FLEXICAST_BUFFER_SIZE 400

#include <click/batchelement.hh>
#include <clicknet/ether.h>
#include <click/etheraddress.hh>
CLICK_DECLS

/*
 * =c
 * FlexiCast([N])
 *
 */

class FlexiCast : public BatchElement {

 public:

  FlexiCast() CLICK_COLD;

  const char *class_name() const override		{ return "FlexiCast"; }
  const char *port_count() const override		{ return "1/1"; }
  const char *processing() const override		{ return PUSH; }

  int configure(Vector<String> &, ErrorHandler *) CLICK_COLD;


  void push_batch(int, PacketBatch *) override;

private:
  Vector<IPAddress> _addresses;
    int _anno;
  Vector<EtherAddress> _dst_mac;
  bool _shallow;
  bool _do_unicast;
  Packet *_buffer[FLEXICAST_BUFFER_SIZE]; // Cloning buffer
};

CLICK_ENDDECLS
#endif
