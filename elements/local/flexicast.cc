/*
 * FlexiCast.{cc,hh} -- element duplicates packets
 * Eddie Kohler
 *
 * Copyright (c) 1999-2000 Massachusetts Institute of Technology
 *
 * Permission is hereby granted, free of charge, to any person obtaining a
 * copy of this software and associated documentation files (the "Software"),
 * to deal in the Software without restriction, subject to the conditions
 * listed in the Click LICENSE file. These conditions include: you must
 * preserve this copyright notice, and you cannot mention the copyright
 * holders in advertising related to the Software without their permission.
 * The Software is provided WITHOUT ANY WARRANTY, EXPRESS OR IMPLIED. This
 * notice is a summary of the Click LICENSE file; the license in that file is
 * legally binding.
 */

#include <click/config.h>
#include "flexicast.hh"
#include <click/args.hh>
#include <click/error.hh>
#include <click/batchbuilder.hh>
#include <click/etheraddress.hh>

CLICK_DECLS

FlexiCast::FlexiCast()
{
  _anno = 0;
}

int
FlexiCast::configure(Vector<String> &conf, ErrorHandler *errh)
{
    unsigned n = noutputs();
    if (Args(conf, this, errh)
        .read_all("CLIENT", _addresses)
        .read("ANNO", AnnoArg(4), _anno)
        .read_or_set("SHALLOW", _shallow, false)
        .read_or_set("UC", _do_unicast, false)
        .read_all("DSTMAC", DefaultArg<Vector<EtherAddress>>(), _dst_mac)
        .complete() < 0)
	return -1;
    return 0;
}

void
FlexiCast::push_batch(int, PacketBatch *batch)
{
  BatchBuilder b;
  int _copies = _addresses.size();
  int nb_per_machine = _copies / 4;
  int c = batch->count();
  // assert(c > 0);
  // assert(c == batch->first()->find_count());
  FOR_EACH_PACKET_SAFE(batch, p) {
      // If we do unicast, we don't duplicate packets, but simply forward them.
      if (_do_unicast) {
        WritablePacket *q = p->uniqueify();
        // assert(q);

        // Get the index based on the IP address.
        uint8_t *x = reinterpret_cast<uint8_t *>(q->network_header() + 16);
        uint8_t i = x[3] - 5;
        uint8_t j = x[2] - 10;

        int index = nb_per_machine * j + i;
        if (index >= _dst_mac.size()) {
          // printf("CA MARCHE PAS: %d %d %d\n", index, _copies, nb_per_machine);
        } else {
        // Change the MAC header.
        click_ip *iph = q->ip_header();
        if (q->length() > 14 && iph->ip_p == IP_PROTO_UDP && (q->udp_header()->uh_dport == htons(4433) || q->udp_header()->uh_dport == htons(9999))) {
          if (q->mac_header()) {
            memcpy(q->mac_header(), (void *)&_dst_mac[index], sizeof(EtherAddress));
          }
        }
        }


        b.append(q);
      } else {
      for (int i = 0 ; i < _copies; i++) {

        WritablePacket* q;
        if (_shallow) {
        /*           
            struct rte_mbuf *mb = p->mb();
            struct rte_mbuf *nmb = DPDKDevice::get_pkt();
            if (unlikely(!nmb)) {
                click_chatter("cannot allocate new pktmbuf");
                return 0;
            }
            nmb->data_off = mb->data_off + extra_headroom;

            rte_pktmbuf_data_len(nmb) = length();
            rte_pktmbuf_pkt_len(nmb) = length();
            WritablePacket *npkt = reinterpret_cast<WritablePacket *>(nmb);
          */
    } else {
           q = p->duplicate(); 
        }
          
        //Store dst IP address
        IPAddress ipa = _addresses[i];


	    uint16_t *x = reinterpret_cast<uint16_t *>(q->network_header() + 16);
	    uint32_t old_hw = (uint32_t) x[0] + x[1];
	    old_hw += (old_hw >> 16);

      click_ip *iph = q->ip_header();

	    memcpy(x, &ipa, 4);
      if (q->length() > 14 && iph->ip_p == IP_PROTO_UDP && q->udp_header()->uh_dport == htons(4433)) {
        if (q->mac_header()) {
          memcpy(q->mac_header(), (void *)&_dst_mac[i], sizeof(EtherAddress));
        } else {
          printf("PAS DE MAC HEADER");
        }
      } else {
        printf("PAS 4433 PORT");
      }

	    uint32_t new_hw = (uint32_t) x[0] + x[1];
	    new_hw += (new_hw >> 16);
	    click_update_in_cksum(&iph->ip_sum, old_hw, new_hw);
	    if (iph->ip_p == IP_PROTO_TCP && IP_FIRSTFRAG(iph)
		&& q->transport_length() >= (int) sizeof(click_tcp))
		click_update_in_cksum(&q->tcp_header()->th_sum, old_hw, new_hw);
	    if (iph->ip_p == IP_PROTO_UDP && IP_FIRSTFRAG(iph)
		&& q->transport_length() >= (int) sizeof(click_udp)
		&& q->udp_header()->uh_sum) {
      click_update_in_cksum(&q->udp_header()->uh_sum, old_hw, new_hw);
    }


        q->set_anno_u32(_anno, ipa.addr());

        
        b.append(q);

        if (b.count >= 32) {
        PacketBatch* nbatch = b.finish();
        if (nbatch) {
           output_push_batch(0, nbatch);
        }
        b.init();
    }
      }
      p->kill();
  }
      }

      if (b.count > 0) {
        // assert(b.count == c);
        PacketBatch* nbatch = b.finish();
        // assert(c == batch->first()->find_count());
        // assert(nbatch->count() == c);
        if (nbatch) {
           output_push_batch(0, nbatch);
        }
    }   


}


CLICK_ENDDECLS

ELEMENT_REQUIRES(batch)
EXPORT_ELEMENT(FlexiCast)
ELEMENT_MT_SAFE(FlexiCast)

