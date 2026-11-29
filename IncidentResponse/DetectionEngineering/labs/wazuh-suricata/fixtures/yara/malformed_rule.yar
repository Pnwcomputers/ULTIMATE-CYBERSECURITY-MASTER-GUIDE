rule PNWC_Lab_Malformed
{
    strings:
        $marker = "PNWC-LAB-CANARY-7F3A" ascii
    condition:
        $undefined_pattern
}
