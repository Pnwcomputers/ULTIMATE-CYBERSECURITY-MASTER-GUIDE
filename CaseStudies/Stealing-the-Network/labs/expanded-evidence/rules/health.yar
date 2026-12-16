rule PNWC_STN_Health_Marker {
    strings:
        $marker = "PNWC-STN-HEALTH-01" ascii
    condition:
        $marker
}
