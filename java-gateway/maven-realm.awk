# Stream Maven's debug output into a strictly coordinate-only role list; no raw logs retained.
/^\[DEBUG\] Populating class realm / {
    role = $NF
    if (role !~ /^plugin>[A-Za-z0-9_.+-]+:[A-Za-z0-9_.+-]+:[A-Za-z0-9_.+-]+$/) role = ""
    next
}
/^\[DEBUG\]   Included: / && role != "" {
    if (NF != 3 || $NF !~ /^[A-Za-z0-9_.+-]+:[A-Za-z0-9_.+-]+:[A-Za-z0-9_.+-]+:[A-Za-z0-9_.+-]+(:[A-Za-z0-9_.+-]+)?$/) exit 2
    print role "|" $NF
}
