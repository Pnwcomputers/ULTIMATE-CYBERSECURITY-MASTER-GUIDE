rule PNWC_Lab_Canary_Text
{
    meta:
        description = "Benign PNWC detection-lab canary marker in synthetic text files"
        scope = "synthetic lab fixtures only"
    strings:
        $marker = "PNWC-LAB-CANARY-7F3A" ascii
    condition:
        $marker
}
