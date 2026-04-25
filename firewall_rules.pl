:- use_module(library(csv)).
:- dynamic log_entry/4.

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
    ->  assertz(log_entry(Seq, Action, ID, Src))
    ;   default_policy(Action),
        assertz(log_entry(Seq, Action, "Default", Src))
    ).

process_logs(InputFile) :-
    default_report_file(OutputFile),
    retractall(log_entry(_, _, _, _)),
    csv_read_file(InputFile, Rows, [functor(packet)]),
    process_rows(Rows, 1),
    append_report_to_file(OutputFile).

process_rows([], _).
process_rows([packet(Src, Dst, Port, Proto)|T], Seq) :-
    analyze_packet(Src, Dst, Port, Proto, Seq),
    NextSeq is Seq + 1,
    process_rows(T, NextSeq).

append_report_to_file(FileName) :-
    open(FileName, append, Stream),
    get_time(TS), format_time(string(DS), "%Y-%m-%d %H:%M:%S", TS),
    format(Stream, "~n---------------------------------------------------------------------------~n", []),
    format(Stream, " LOGIGUARD AGGREGATED REPORT | Timestamp: ~w~n", [DS]),
    format(Stream, "---------------------------------------------------------------------------~n", []),
    format(Stream, "~w~t~12| ~w~t~25| ~w~t~45| ~w~t~65| ~w~n", 
           ['Sequences', 'Action', 'Source IP', 'Rule ID', 'Status']),
    format(Stream, "---------------------------------------------------------------------------~n", []),
    
    findall(log(S, A, R, IP), log_entry(S, A, R, IP), LogsList),
    write_aggregated_rows(LogsList, Stream),
    
    format(Stream, "---------------------------------------------------------------------------~n", []),
    close(Stream),
    format("✅ Aggregated report appended to: ~w~n", [FileName]).

write_aggregated_rows([], _).
write_aggregated_rows([log(S, A, R, IP) | T], Stream) :-
    find_end_of_sequence(T, A, R, IP, S, EndS, Remaining),
    (S == EndS -> SeqRange = S ; format(string(SeqRange), "~w-~w", [S, EndS])),
    (A == allow -> Status = 'SAFE' ; Status = 'BLOCK'),
    format(Stream, "~w~t~12| ~w~t~25| ~w~t~45| ~w~t~65| [~w]~n", [SeqRange, A, IP, R, Status]),
    write_aggregated_rows(Remaining, Stream).

find_end_of_sequence([log(S2, A, R, IP) | T], A, R, IP, _, EndS, Remaining) :-
    !, find_end_of_sequence(T, A, R, IP, S2, EndS, Remaining).
find_end_of_sequence(List, _, _, _, LastS, LastS, List).