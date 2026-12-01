#!/usr/bin/env node
/*
 * Runs the browser-side unit tests (*_test.js in this directory) in Node: each test is evaluated in a
 * context that has loaded the GUI scripts it needs, with minimal window / document / jQuery stand-ins.
 * A test is an expression returning "N passed, M failed[: details]".
 *
 *   node boundgate/tests/run_js_tests.js       exit code = number of failed test files
 */
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const here = __dirname;
/* the source tree: src/ of this repository, or core/src next to os-policy/ in the development tree */
const src = [path.join(here, '..', '..', 'src'), path.join(here, '..', '..', 'core', 'src')].find((d) => fs.existsSync(d));
const js = path.join(src, 'opnsense', 'www', 'js');
const TESTS = {
    'ip_input_test.js': [path.join(js, 'ospolicy', 'ospolicy_form.js')],
};

function context() {
    const noop = function () { return chain; };
    const chain = new Proxy(noop, {get: (target, prop) => (prop === 'length' ? 0 : chain), apply: () => chain});
    const window = {navigator: {language: 'en'}, location: {pathname: '/', search: ''}, addEventListener() {}};
    const document = {addEventListener() {}, createElement: () => chain, querySelector: () => null, head: chain,
        querySelectorAll: () => [], getElementsByTagName: () => [], documentElement: {}, body: chain};
    window.document = document;
    const ctx = {window, document, jQuery: chain, $: chain, console, setTimeout, clearTimeout};
    ctx.self = window;
    return vm.createContext(ctx);
}

let failed = 0;
for (const [test, deps] of Object.entries(TESTS)) {
    const ctx = context();
    let result;
    try {
        for (const dep of deps) {
            vm.runInContext(fs.readFileSync(dep, 'utf8'), ctx, {filename: dep});
        }
        result = String(vm.runInContext(fs.readFileSync(path.join(here, test), 'utf8'), ctx, {filename: test}));
    } catch (err) {
        result = '0 passed, 1 failed: ' + err.stack;
    }
    const m = /^(\d+) passed, (\d+) failed/.exec(result);
    const ok = m && m[2] === '0' && m[1] !== '0';
    console.log((ok ? 'PASS ' : 'FAIL ') + test + ': ' + result);
    if (!ok) {
        failed++;
    }
}
process.exit(failed);
