import "hash"

rule LAB_Hash_Demo
{
    meta:
        description = "Exact-file match. Replace the hash with the one you just computed."
    condition:
        hash.sha256(0, filesize) == "PASTE_SHA256_HERE"
}
