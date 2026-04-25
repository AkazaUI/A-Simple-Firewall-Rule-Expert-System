:- use_module(library(csv)).
:- dynamic log_entry/5. % التسلسل، القرار، رقم القاعدة، المصدر، المنفذ

default_report_file('Final_Security_Report.txt').

rule(1, deny, "192.168.1.50", _, _, _, high).
rule(2, allow, "10.0.0.5", _, 22, tcp, low).
rule(3, deny, _, _, 22, tcp, medium).
rule(4, allow, _, _, 80, tcp, low).
rule(5, allow, _, _, 443, tcp, low).
rule(6, deny, _, "8.8.8.8", _, udp, low).
default_policy(deny).

analyze_packet(Src, Dst, Port, Proto, Seq) :-
    (   rule(ID, Action, Src, Dst, Port, Proto, _)
    ->  assertz(log_entry(Seq, Action, ID, Src, Port))
    ;   default_policy(Action),
        assertz(log_entry(Seq, Action, "Default", Src, Port))
    ).

process_logs(InputFile) :-
    default_report_file(OutputFile),
    retractall(log_entry(_, _, _, _, _)),
    csv_read_file(InputFile, Rows, [functor(packet)]),
    process_rows(Rows, 1),
    append_report_to_file(OutputFile).

process_rows([], _).
process_rows([packet(Src, Dst, Port, Proto)|T], Seq) :-
    analyze_packet(Src, Dst, Port, Proto, Seq),
    NextSeq is Seq + 1,
    process_rows(T, NextSeq).

write_aggregated_rows([], _).
write_aggregated_rows([log(S, A, R, IP, P) | T], Stream) :-
    find_end_of_sequence(T, A, R, IP, P, S, EndS, Remaining),
    (S == EndS -> SeqRange = S ; format(string(SeqRange), "~w-~w", [S, EndS])),
    (A == allow -> Status = 'SAFE' ; Status = 'BLOCK'),
    format(Stream, "~w~t~12| ~w~t~25| ~w~t~45| ~w~t~55| ~w~t~65| [~w]~n", [SeqRange, A, IP, R, P, Status]),
    write_aggregated_rows(Remaining, Stream).

find_end_of_sequence([log(S2, A, R, IP, P) | T], A, R, IP, P, _, EndS, Remaining) :-
    !, find_end_of_sequence(T, A, R, IP, P, S2, EndS, Remaining).
find_end_of_sequence(List, _, _, _, _, LastS, LastS, List).

detect_port_scan(IP, Count) :-
    setof(P, S^A^R^log_entry(S, A, R, IP, P), Ports),
    length(Ports, Count),
    Count > 3. 

append_report_to_file(FileName) :-
    open(FileName, append, Stream),
    get_time(TS), format_time(string(DS), "%Y-%m-%d %H:%M:%S", TS),
    format(Stream, "~n---------------------------------------------------------------------------~n", []),
    format(Stream, " LOGIGUARD INTELLIGENCE REPORT | Timestamp: ~w~n", [DS]),
    format(Stream, "---------------------------------------------------------------------------~n", []),
    format(Stream, "~w~t~12| ~w~t~25| ~w~t~45| ~w~t~55| ~w~t~65| ~w~n", 
           ['Seqs', 'Action', 'Source IP', 'Rule', 'Port', 'Status']),
    format(Stream, "---------------------------------------------------------------------------~n", []),
    
    findall(log(S, A, R, IP, P), log_entry(S, A, R, IP, P), LogsList),
    write_aggregated_rows(LogsList, Stream),
    
    format(Stream, "~n[!] SECURITY INTELLIGENCE SUMMARY:~n", []),
    (   setof(ScannerIP-PCount, detect_port_scan(ScannerIP, PCount), Scanners)
    ->  forall(member(SIP-PC, Scanners), 
               format(Stream, "-> ALERT: Host [~w] identified as SCANNER (~w ports probed)!~n", [SIP, PC]))
    ;   format(Stream, "-> No suspicious scanning patterns detected.~n", [])
    ),
    
    format(Stream, "---------------------------------------------------------------------------~n", []),
    close(Stream),
    format("✅ Intelligence report successfully updated: ~w~n", [FileName]).