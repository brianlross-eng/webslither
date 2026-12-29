// Temporary review probe — verifies claimed bugs. Delete after review.
use js::engine::JsEngine;

fn r(code: &str) -> String {
    let mut e = JsEngine::new();
    match e.evaluate(code) {
        js::engine::JsResult::Ok(s) => s,
        js::engine::JsResult::Err(e) => format!("ERR:{}", e),
    }
}

#[test]
fn probe() {
    // 1. >> silently becomes >
    println!("shift: {}", r("var x = 8; x >> 1"));          // JS: 4. Here: 8>1 -> true?
    // 2. single & and | dropped
    println!("bitand: {}", r("var a = 6; var b = 3; a & b")); // JS: 2. Here: a; b -> 3
    println!("bitor: {}", r("var a = 6; var b = 1; a | b"));  // JS: 7. Here: 1
    // 3. ~ and ^ dropped
    println!("tilde: {}", r("var x = 5; ~x"));               // JS: -6. Here: 5
    println!("xor: {}", r("var a = 5; a ^ 3"));              // JS: 6. Here: 5; 3 -> 3
    // 4. block comments
    println!("blockcomment: {}", r("/* hi */ var x = 5; x"));
    // 5. hex / exponent
    println!("hex: {}", r("var x = 0xFF; x"));               // JS: 255. Here: 0; xFF -> undefined
    println!("exp: {}", r("var x = 1e3; x"));                // JS: 1000. Here: 1; e3 -> undefined
    // 6. dot eaten after integer
    println!("intdot: {}", r("var x = 5; x.toFixed(1)"));    // undefined here
    // 7. multi-param paren arrow
    println!("arrow2: {}", r("var f = (a, b) => a + b; f(2, 3)")); // JS: 5
    // 8. compound assign on property
    println!("propcompound: {}", r("var o = {n: 1}; o.n += 5; o.n")); // JS: 6
    println!("idxcompound: {}", r("var a = [1]; a[0] += 5; a[0]"));   // JS: 6
    // 9. prefix ++
    println!("prefixinc: {}", r("var i = 0; ++i; i"));       // JS: 1
    // 10. for-in
    println!("forin: {}", r("var o = {a:1, b:2}; var s = 0; for (var k in o) { s += 1; } s")); // JS: 2
    // 11. for(;;)
    println!("forever: {}", r("var n = 0; for(;;) { n += 1; if (n > 3) break; } n")); // JS: 4
    // 12. == coercion
    println!("eq1: {}", r("1 == '1'"));                      // JS: true
    println!("eq2: {}", r("'5' == 5"));                      // JS: true
    println!("eq3: {}", r("null == undefined"));             // JS: true
    println!("eq4: {}", r("0 == false"));                    // JS: true
    // 13. typeof undefined var
    println!("typeofu: {}", r("typeof someMissingVar"));     // JS: "undefined"
    // 14. document.cookie capture
    let mut e = JsEngine::new();
    let _ = e.evaluate("document.cookie = 'session=abc123; Path=/'");
    println!("cookie_read: {}", match e.evaluate("document.cookie") {
        js::engine::JsResult::Ok(s) => s, js::engine::JsResult::Err(x) => format!("ERR:{}", x),
    });
    println!("engine_cookie: {:?}", e.get_cookie("session")); // JS jar: should be Some("abc123")
    // 15. nested index assign
    println!("nested: {}", r("var arr = []; arr[0] = []; arr[0][0] = 42; arr[0][0]")); // JS: 42
    // 16. chained index read
    println!("chainread: {}", r("var m = [[1,2],[3,4]]; m[1][0]")); // JS: 3
    // 17. nested prop assign
    println!("nestedprop: {}", r("var w = {n: {x: 1}}; w.n.x = 9; w.n.x")); // JS: 9
    // 18. sparse array OOM-ish (1e8 Nils)
    println!("sparse: {}", r("var a = []; a[100000000] = 1; a.length")); // JS: 100000001
    // 19. Math.random via alias constant?
    println!("rand1: {}", r("var m = Math; m.random()"));
    println!("rand2: {}", r("var m = Math; m.random()"));
    println!("rand3: {}", r("var r = Math.random; r()"));
    // 20. URI encoding identity
    println!("enc: {}", r("encodeURIComponent('a b&c=d')")); // JS: a%20b%26c%3D
    // 21. substring reversed underflow
    println!("subrev: {}", r("'hello'.substring(3, 1)"));    // JS: "hel"
    // 22. slice negative end
    println!("sliceneg: {}", r("'hello'.slice(1, -1)"));     // JS: "ell"
    // 23. sort strings
    println!("sortstr: {}", r("var a = ['b','a','c']; a.sort(); a.join(',')")); // JS: a,b,c
    println!("sortnum: {}", r("var a = [10,9,1]; a.sort(); a.join(',')"));      // JS: 1,10,9
    // 24. map broken
    println!("map: {}", r("var a = [1,2,3]; a.map(function(x){ return x*2; }).join(',')")); // JS: 2,4,6
    println!("maparrow: {}", r("var a = [1,2,3]; a.map(function(x){ return x*2; })"));
    // 25. filter/forEach/reduce missing
    println!("filter: {}", r("var a = [1,2,3,4]; a.filter(function(x){ return x > 2; }).join(',')")); // JS: 3,4
    println!("foreach: {}", r("var s = 0; var a = [1,2,3]; a.forEach(function(x){ s += x; }); s"));   // JS: 6
    println!("reduce: {}", r("var a = [1,2,3]; a.reduce(function(a,b){ return a+b; }, 0)"));          // JS: 6
    // 26. Date.now frozen
    println!("datenow: {}", r("Date.now()"));
    println!("perfnow: {}", r("var t = Date.now(); t + 1"));
    // 27. parseInt radix
    println!("pint: {}", r("parseInt('0x1F')"));             // JS: 31
    println!("pint2: {}", r("parseInt(42)"));                // JS: 42
    // 28. randomUUID constant
    println!("uuid1: {}", r("window.crypto.randomUUID()"));
    println!("uuid2: {}", r("window.crypto.randomUUID()"));
    // 29. setTimeout fn arg
    println!("timeoutfn: {}", r("var x = 0; setTimeout(function(){ x = 1; }, 0); x")); // JS: 0 (async) but callback never runs here
    // 30. evaluate_str double-fire
    let mut e2 = JsEngine::new();
    let _ = e2.evaluate("var count = 0;");
    let v = e2.evaluate_str("count = count + 1; setTimeout('count = count * 10;', 0); count");
    println!("doublefire: {}", v); // JS-ish: callback runs once -> count 10? here re-eval doubles
    // 31. obj.prop++ silent
    println!("proppostinc: {}", r("var o = {c: 1}; o.c++; o.c")); // JS: 2
    // 32. arr[i].push chained
    println!("arrpush: {}", r("var a = [[1],[2]]; a[0].push(9); a[0].join(',')")); // JS: 1,9
    // 33. delete no-op
    println!("delete: {}", r("var n = {webdriver: true}; delete n.webdriver; n.webdriver")); // JS: undefined
    // 34. new no-op
    println!("new: {}", r("function P(){ this.x = 1; } var p = new P(); p.x")); // JS: 1
    // 35. instanceof no-op
    println!("inst: {}", r("function P(){} var p = new P(); p instanceof P"));
    // 36. throw no-op
    println!("throw: {}", r("try { throw 'boom'; } catch(e) { 'caught:' + e }")); // JS: caught:boom
    // 37. === vs == identical
    println!("strict: {}", r("1 === '1'"));                  // JS: false (correct here)
    println!("loose: {}", r("1 == '1'"));                    // JS: true (broken)
    // 38. unary minus chain depth (parse_unary unbounded)
    let deep = "-".repeat(60000) + "1";
    println!("unarychain: {}", r(&deep));
    // 39. null/undefined ===
    println!("nu: {}", r("null === undefined"));             // JS: false; here true
    // 40. string + number coercion in ==
    println!("eqstr: {}", r("'abc' == 0"));
    println!("eqempty: {}", r("'' == 0"));                   // JS: true
}