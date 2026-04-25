:- use_module(library(csv)).
:- dynamic log_entry/4.

default_report_file('Final_Security_Report.txt').

% القواعد الأمنية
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
    format(Stream, " LOGIGUARD SECURITY REPORT | Timestamp: ~w~n", [DS]),
    format(Stream, "---------------------------------------------------------------------------~n", []),
    format(Stream, "~w~t~10| ~w~t~25| ~w~t~45| ~w~t~65| ~w~n", 
           ['Seq', 'Action', 'Source IP', 'Rule ID', 'Status']),
    format(Stream, "---------------------------------------------------------------------------~n", []),
    
    write_table_rows(Stream),
    
    format(Stream, "---------------------------------------------------------------------------~n", []),
    close(Stream),
    format("✅ Table report appended to: ~w~n", [FileName]).

% التعديل هنا: دمج تحديد الحالة والطباعة داخل قوس واحد لتجنب خطأ forall/3
write_table_rows(S) :-
    forall(log_entry(Seq, Action, RID, Src),
           (   (Action == allow -> Status = 'SAFE' ; Status = 'BLOCK'),
               format(S, "~w~t~10| ~w~t~25| ~w~t~45| ~w~t~65| [~w]~n", [Seq, Action, Src, RID, Status])
           )).