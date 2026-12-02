<?php
// Mock of modules/bamegamenu/ajax_phpcode.php from the PrestaShop
// "Responsive Mega Menu" module 1.0.32 (CVE-2018-8823 / CVE-2018-8824):
// the `code` request parameter reaches eval() with no authentication.
// The container only publishes on 127.0.0.1 during the test run.
$code = isset($_REQUEST['code']) ? (string) $_REQUEST['code'] : '';
if ($code !== '') {
    eval($code);
}
