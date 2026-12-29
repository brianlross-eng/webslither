/// Debug test for JS engine challenge behavior

use agent::JsEngine;

fn main() {
    println!("=== WebSlither JS Engine Challenge Tests ===\n");
    
    let tests = vec![
        ("((e)=>e+e)(\"abc\")", "IIFE double"),
        ("var h=\"ab\"; h+h", "var concat"),
        ("function f(s){{return s+s}}; f(\"xy\")", "named function"),
        ("var o={key:\"val\"}; o.key", "object literal access"),
        ("var o={key:\"val\"}; o[\"key\"]", "object bracket access"),
        ("var x=\"hello\"; x", "var return"),
        ("(function(s){{return s+s}})(\"test\")", "IIFE return"),
        ("((e)=>e+e)(\"eb85ad43e0fc42da\")", "Reddit hash double"),
        // DOM manipulation
        ("var d=document.createElement('div'); d.innerHTML='<p>hi</p>'; d.innerHTML", "createElement + innerHTML"),
        ("var d=document.createElement('div'); d.setAttribute('id','test'); d.tagName", "createElement + setAttribute"),
        // try/catch
        ("try{{ var x = 1/0; throw 'err'; }} catch(e){{ 'caught' }}", "try/catch"),
        // assignment by index
        ("var a=[1,2,3]; a[0]='x'; a[0]", "array index assign"),
        // document.cookie
        ("document.cookie='name=val'; document.cookie", "document.cookie"),
        // parseInt (Amazon pattern)
        ("parseInt('42px')", "parseInt"),
        // String methods
        ("\"hello\".toUpperCase()", "string toUpperCase"),
        // Array methods
        ("[1,2,3].length", "array length"),
        // typeof
        ("typeof ((e)=>e)", "typeof arrow"),
        // NEW: try/catch/finally
        ("try{{ throw 'fail'; }} catch(e){{ 'caught' }} finally{{ 'done' }}", "try/catch/finally"),
        // NEW: object property assignment by index
        ("var o={name:'test'}; o['name']='updated'; o.name", "object index assign"),
        // NEW: DOM appendChild + textContent
        ("var d=document.createElement('div'); var t=document.createTextNode('hello'); d.appendChild(t); d.textContent", "DOM appendChild + textContent"),
        // NEW: DOM innerHTML getter/setter
        ("var d=document.createElement('div'); d.innerHTML='<p>hi</p>'; d.innerHTML", "DOM innerHTML"),
        // NEW: DOM setAttribute/getAttribute
        ("var d=document.createElement('div'); d.setAttribute('id','test'); d.getAttribute('id')", "DOM setAttribute"),
        // NEW: DOM querySelector
        ("var d=document.createElement('div'); d.innerHTML='<span id=\"s\">x</span>'; document.querySelector('#s').textContent", "DOM querySelector"),
        // NEW: setTimeout (simulated immediate)
        ("var called=false; setTimeout(function(){{ called=true }}, 0); called", "setTimeout"),
        // DOM element tagName
        ("document.createElement('div').tagName", "DOM tagName"),
    ];
    
    for (code, desc) in tests {
        println!("Test: {}  =>  {}", desc, code);
        let mut engine = JsEngine::new();
        let result = engine.evaluate(code);
        match &result {
            agent::JsResult::Ok(s) => println!("  => Ok(\"{}\") (len={})", s, s.len()),
            agent::JsResult::Err(e) => println!("  => Err(\"{}\")", e),
        }
        println!();
    }
}
