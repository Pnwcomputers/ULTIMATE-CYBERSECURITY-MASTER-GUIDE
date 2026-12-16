# Zeek 9.0.2 DNS event signature; offline canary only.
@load base/protocols/dns

event dns_request(c: connection, msg: dns_msg, query: string, qtype: count, qclass: count, original_query: string)
    {
    if ( query == "stn-lab-42.example.test" && qtype == 1 && qclass == 1 )
        print "PNWC_STN_DNS_MATCH";
    }
