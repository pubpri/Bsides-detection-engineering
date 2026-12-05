rule LAB_PHP_v1
{
    strings:
        $php = "<?php"
        $req = "$_GET"
    condition:
        $php and $req
}
