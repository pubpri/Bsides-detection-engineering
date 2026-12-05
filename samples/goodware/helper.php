<?php
// Legitimate app code using request params benignly - a tuning false positive
$page = isset($_GET['page']) ? (int)$_GET['page'] : 1;
$rows = get_rows_for_page($page);   // parameterised, no dynamic execution
render($rows);
?>
