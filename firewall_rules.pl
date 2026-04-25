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
    respond(Action, ID, Severity).

analyze_packet(_, _, _, _) :-
    default_policy(Action),
    respond(Action, "Default Policy", low).

respond(Action, RuleID, Severity) :-
    assertz(log_entry(Action, RuleID, Severity)).

process_logs_file(InputFile, OutputFile) :-
    retractall(log_entry(_, _, _)),
    csv_read_file(InputFile, Rows, [functor(packet)]),
    maplist(process_row, Rows),
    save_report_to_file(OutputFile).

process_row(packet(Src, Dst, Port, Proto)) :-
    analyze_packet(Src, Dst, Port, Proto).

save_report_to_file(OutputFile) :-
    tell(OutputFile),
    generate_final_report,
    told,
    format("✅ Report has been successfully saved to: ~w~n", [OutputFile]).

generate_final_report :-
    aggregate_all(count, log_entry(allow, _, _), Allowed),
    aggregate_all(count, log_entry(deny, _, _), Denied),
    Total is Allowed + Denied,
    format("=======================================~n"),
    format("   FIREWALL AUTOMATION REPORT~n"),
    format("=======================================~n"),
    format("Total Packets Processed: ~w~n", [Total]),
    format("Allowed: ~w~n", [Allowed]),
    format("Denied:  ~w~n", [Denied]),
    (Denied > 2 -> writeln("Status: [CRITICAL] Immediate action required!"); writeln("Status: [SAFE] System is stable.")),
    format("=======================================~n"),
    format("Generated on: 2026-04-24~n").