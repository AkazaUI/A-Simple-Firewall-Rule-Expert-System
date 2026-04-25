:- use_module(library(csv)).
:- dynamic log_entry/3.

default_report_file('Final_Security_Report.txt').

rule(1, deny, "192.168.1.50", _, _, _, high).
rule(2, allow, "10.0.0.5", _, 22, tcp, low).
rule(3, deny, _, _, 22, tcp, medium).
rule(4, allow, _, _, 80, tcp, low).
rule(5, allow, _, _, 443, tcp, low).
rule(6, deny, _, "8.8.8.8", _, udp, low).

default_policy(deny).

analyze_packet(Src, Dst, Port, Proto) :-
    rule(ID, Action, Src, Dst, Port, Proto, _Severity),
    !,
    respond(Action, ID, Src).

analyze_packet(Src, _, _, _) :-
    default_policy(Action),
    respond(Action, "Default Policy", Src).

respond(Action, RuleID, Src) :-
    assertz(log_entry(Action, RuleID, Src)).

process_logs(InputFile) :-
    default_report_file(OutputFile),
    retractall(log_entry(_, _, _)),
    csv_read_file(InputFile, Rows, [functor(packet)]),
    maplist(process_row, Rows),
    append_report_to_file(OutputFile).

process_row(packet(Src, Dst, Port, Proto)) :-
    analyze_packet(Src, Dst, Port, Proto).

append_report_to_file(FileName) :-
    open(FileName, append, Stream),
    get_time(TimeStamp),
    format_time(string(DateStr), "%Y-%m-%d %H:%M:%S", TimeStamp),
    
    format(Stream, "~n=======================================~n", []),
    format(Stream, "INSPECTION DATE: ~w~n", [DateStr]),
    write_stats_to_stream(Stream),
    close(Stream),
    format("✅ New results appended to: ~w~n", [FileName]).

write_stats_to_stream(S) :-
    aggregate_all(count, log_entry(allow, _, _), Allowed),
    aggregate_all(count, log_entry(deny, _, _), Denied),
    format(S, "Status: Processed ~w packets.~n", [Allowed + Denied]),
    format(S, "Results: [Allowed: ~w] | [Denied: ~w]~n", [Allowed, Denied]),
    (Denied > 0 -> format(S, "Alert: ~w suspicious activities logged.~n", [Denied]); format(S, "Alert: No threats detected.~n", [])),
    format(S, "=======================================~n", []).