rule PNWC_STN_Lab_Marker {
    meta:
        description = "Inert synthetic file marker, not malware"
    strings:
        $marker = "PNWC-STN-LAB-42" ascii
    condition:
        $marker
}
