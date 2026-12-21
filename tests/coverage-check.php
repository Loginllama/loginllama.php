<?php

[, $file, $threshold] = $argv + [null, 'build/coverage.xml', 75];
$metrics = simplexml_load_file($file)->project->metrics;
$percent = (int) $metrics['statements'] > 0 ? 100 * (int) $metrics['coveredstatements'] / (int) $metrics['statements'] : 0;
$line = sprintf('Line coverage: %.2f%%', $percent);
echo $line . PHP_EOL;
if ($summary = getenv('GITHUB_STEP_SUMMARY')) {
    file_put_contents($summary, "$line (threshold $threshold%)\n", FILE_APPEND);
}
if ($percent < $threshold) {
    fwrite(STDERR, "Below the $threshold% threshold\n");
    exit(1);
}
