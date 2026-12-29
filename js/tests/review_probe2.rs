// Temporary review probe 2 — focused verification.
use js::engine::JsEngine;

fn r(e: &mut JsEngine, code: &str) -> String {
    match e.evaluate(code) {
        js::engine::JsResult::Ok(s) => s,
        js::engine::JsResult::Err(x) => format!("ERR:{}", x),
    }
}

#[test]
fn probe2() {
    let mut e = JsEngine::new();
    // throw semantics
    println!("throw1: {}", r(&mut e, "try { throw 'boom'; } catch(err) { 'caught:' + err }"));
    println!("throw2: {}", r(&mut e, "var x = 0; try { throw 'boom'; } catch(err) { x = 1; } x"));
    println!("throw3: {}", r(&mut e, "try { throw 'boom'; } catch(err) { err }"));
    // uuid with injection
    let inj = js::navigator::full_injection_script("chrome_120");
    let mut e2 = JsEngine::new();
    let _ = r(&mut e2, &inj);
    println!("uuid_inj1: {}", r(&mut e2, "window.crypto.randomUUID()"));
    println!("uuid_inj2: {}", r(&mut e2, "window.crypto.randomUUID()"));
    println!("nav_ua: {}", r(&mut e2, "navigator.userAgent"));
    println!(" webdriver: {}", r(&mut e2, "navigator.webdriver"));
    // unary chain deeper
    for n in [100000usize, 200000, 400000] {
        let deep = "-".repeat(n) + "1";
        println!("unary{}: {}", n, r(&mut e, &deep));
    }
    // number methods
    println!("paren_fixed: {}", r(&mut e, "(5).toFixed(1)"));
    println!("str_fixed: {}", r(&mut e, "(5.5).toFixed(1)"));
    // assignment forms
    println!("assign_and: {}", r(&mut e, "var a = 6; var b = 3; var c = a & b; c"));
    println!("shift_expr: {}", r(&mut e, "var x = 8; var y = x >> 1; y"));
    println!("shift_assign: {}", r(&mut e, "var x = 8; x >>= 1; x"));
    // comment in expression
    println!("comment_expr: {}", r(&mut e, "var x = 5 /* two */ + 1; x"));
    println!("comment_mid: {}", r(&mut e, "var x = (1 + 2) /* c */ * 3; x"));
    // for-of
    println!("forof: {}", r(&mut e, "var a = [1,2,3]; var s = 0; for (var v of a) { s += v; } s"));
    // array length set
    println!("lenset: {}", r(&mut e, "var a = [1,2,3]; a.length = 1; a.join(',')"));
    // JSON.stringify
    println!("stringify: {}", r(&mut e, "JSON.stringify({a: 1, b: 'x'})"));
    // String/Number/Boolean constructors
    println!("strctor: {}", r(&mut e, "String(42)"));
    println!("numctor: {}", r(&mut e, "Number('42px')"));
    // this at top level
    println!("thistop: {}", r(&mut e, "this"));
    // method on object via var
    println!("objmethod: {}", r(&mut e, "var o = {f: function(x){ return x + 1; }}; o.f(1)"));
    // closure capture
    println!("closure: {}", r(&mut e, "function mk(){ var x = 5; return function(){ return x; }; } var f = mk(); f()"));
    // nested function recursion with param read after
    println!("recparam: {}", r(&mut e, "function f(n){ if(n<=0) return 0; return f(n-1)*n; } f(4)"));
    // window.x writeback
    println!("winwrite: {}", r(&mut e, "window.foo = 42; window.foo"));
    // navigator.connection.effectiveType write
    println!("navconn: {}", r(&mut e, "navigator.connection.effectiveType = '3g'; navigator.connection.effectiveType"));
    // document.cookie read before set
    let mut e3 = JsEngine::new();
    println!("cookiefresh: {}", r(&mut e3, "document.cookie"));
    println!("typeofdoc: {}", r(&mut e3, "typeof document"));
    // setTimeout with string callback ordering
    let mut e4 = JsEngine::new();
    println!("t1: {}", r(&mut e4, "var log = ''; setTimeout('log += \"a\";', 0); setTimeout('log += \"b\";', 0); log"));
    // string replace with function (randomUUID inner)
    println!("replacefn: {}", r(&mut e, "'abc'.replace(function(c){ return c.toUpperCase(); })"));
    // regex literal
    println!("regex: {}", r(&mut e, "'a1b2'.replace(/[0-9]/g, 'X')"));
    // template literal
    println!("template: {}", r(&mut e, "var n = 1; `n=${n}`"));
    // spread
    println!("spread: {}", r(&mut e, "var a = [1,2]; var b = [...a, 3]; b.join(',')"));
    // getter/setter in object literal
    println!("getset: {}", r(&mut e, "var o = {get x(){ return 1; }}; o.x"));
    // class
    println!("class: {}", r(&mut e, "class A { constructor(){ this.x = 1; } } new A().x"));
    // optional chaining / nullish
    println!("optchain: {}", r(&mut e, "var o = null; o?.x"));
    println!("nullish: {}", r(&mut e, "var x = null; x ?? 5"));
    // exponent operator
    println!("powop: {}", r(&mut e, "2 ** 10"));
    // in operator
    println!("inop: {}", r(&mut e, "'x' in {x: 1}"));
    // void, do-while, switch, label, debugger
    println!("dowhile: {}", r(&mut e, "var i = 0; do { i++; } while (i < 3); i"));
    println!("switch: {}", r(&mut e, "var x = 2; switch(x){ case 1: x = 10; break; case 2: x = 20; break; } x"));
    println!("void: {}", r(&mut e, "void 0"));
    // comma in for step
    println!("forstep: {}", r(&mut e, "var s=0; for(var i=0,j=10;i<3;i++,j--){s+=i;} s"));
    // destructuring
    println!("destr: {}", r(&mut e, "var [a,b] = [1,2]; a + b"));
    // default params
    println!("defparam: {}", r(&mut e, "function f(a, b = 5){ return a + b; } f(1)"));
    // rest params
    println!("restparam: {}", r(&mut e, "function f(...a){ return a.length; } f(1,2,3)"));
    // string repeat/padStart
    println!("repeat: {}", r(&mut e, "'ab'.repeat(3)"));
    // array from/of
    println!("arrayfrom: {}", r(&mut e, "Array.from([1,2,3]).join(',')"));
    // Number.MAX_SAFE_INTEGER etc
    println!("maxsafe: {}", r(&mut e, "Number.MAX_SAFE_INTEGER"));
    // parseInt with radix
    println!("pinradix: {}", r(&mut e, "parseInt('ff', 16)"));
    // escape sequences in strings
    println!("esc: {}", r(&mut e, "'a\\u0041b'"));
    println!("esc2: {}", r(&mut e, "'tab\there'"));
    // unicode ident
    println!("unid: {}", r(&mut e, "var \u{03b1} = 1; \u{03b1}"));
    // ASI (automatic semicolon insertion)
    println!("asi: {}", r(&mut e, "var x = 1\nvar y = 2\nx + y"));
    // newline after return
    println!("returnnl: {}", r(&mut e, "function f(){ return\n1; } f()"));
}