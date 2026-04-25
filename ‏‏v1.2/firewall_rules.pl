:- use_module(library(csv)).
:- dynamic log_entry/3.

rule(1, deny, "192.168.1.50", _, _, _, high).
rule(2, allow, "10.0.0.5", _, 22, tcp, low).
rule(3, deny, _, _, 22, tcp, medium).
rule(4, allow, _, _, 80, tcp, low).
rule(5, allow, _, _, 443, tcp, low).
rule(6, deny, _, "8.8.8.8", _, udp, low).

default_policy(deny).

analyze_packet(Src, Dst, Port, Proto) :-
    rule(ID, Action, Src, Dst, Port, Proto, Severity),
    !,
    respond(Action, ID, Severity, Src).

analyze_packet(Src, _, _, _) :-
    default_policy(Action),
    respond(Action, "Default Policy", low, Src).

respond(Action, RuleID, _Severity, Src) :-
    assertz(log_entry(Action, RuleID, Src)).

process_logs_file(InputFile, OutputFile) :-
    retractall(log_entry(_, _, _)),
    csv_read_file(InputFile, Rows, [functor(packet)]),
    maplist(process_row, Rows),
    save_report_to_file(OutputFile).

process_row(packet(Src, Dst, Port, Proto)) :-
    analyze_packet(Src, Dst, Port, Proto).

detect_brute_force(AttackerIP) :-
    log_entry(deny, _, AttackerIP),
    aggregate_all(count, log_entry(deny, _, AttackerIP), Count),
    Count > 2.

save_report_to_file(OutputFile) :-
    tell(OutputFile),
    generate_final_report,
    told,
    format("✅ Intelligence Report saved to: ~w~n", [OutputFile]).

generate_final_report :-
    aggregate_all(count, log_entry(allow, _, _), Allowed),
    aggregate_all(count, log_entry(deny, _, _), Denied),
    setof(IP, detect_brute_force(IP), Attackers),
    format("=======================================~n"),
    format("   LOGIGUARD INTELLIGENCE REPORT~n"),
    format("=======================================~n"),
    format("Total Packets: ~w~n", [Allowed + Denied]),
    format("Allowed: ~w | Denied: ~w~n", [Allowed, Denied]),
    format("---------------------------------------~n"),
    format("TREATH INTELLIGENCE SUMMARY:~n"),
    (nonvar(Attackers) -> 
        format("BRUTE FORCE DETECTED FROM:~n"),
        forall(member(AIP, Attackers), format("- IP: ~w (Multiple failed attempts)~n", [AIP]))
    ;   writeln("Status: No suspicious patterns detected.")),
    format("=======================================~n").