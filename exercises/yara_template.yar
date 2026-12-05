// TODO: write a rule that flags the ARTEX web shell but NOT goodware helper.php
import "hash"
rule EX_ARTEX_WebShell {
    meta:
        author = "you"
    strings:
        // TODO: markers (artefact name / staging folder / account)
    condition:
        // TODO
}
