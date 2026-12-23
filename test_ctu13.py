from ctu13 import read


def test_read_keeps_outgoing_connections_and_c2_labels(tmp_path):
    flows = tmp_path / "x.binetflow"
    start = "2011/08/15 10:42:52.613616,1.0"
    flows.write_text(
        "StartTime,Dur,Proto,SrcAddr,Sport,Dir,DstAddr,Dport,State,sTos,dTos,TotPkts,TotBytes,SrcBytes,Label\n"
        f"{start},tcp,147.32.84.165,1,->,192.0.2.1,80,CON,0,0,2,300,100,flow=From-Botnet-V1-TCP-CC1-HTTP\n"
        f"{start},tcp,147.32.84.165,1,->,192.0.2.2,80,CON,0,0,2,300,100,flow=From-Botnet-V1-TCP-Established\n"
        f"{start},udp,192.0.2.3,1,->,147.32.84.165,53,CON,0,0,2,300,100,flow=Background\n"
        f"{start},icmp,147.32.84.165,1,->,192.0.2.4,,CON,0,0,2,300,100,flow=Background\n", encoding="utf-8")
    log, bad = read(flows)
    assert [row[1:] for row in log] == [("147.32.84.165", "192.0.2.1", "80", 100, 200), ("147.32.84.165", "192.0.2.2", "80", 100, 200)]
    assert bad == {("147.32.84.165", "192.0.2.1", "80")}
