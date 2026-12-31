// navigator-like object for JavaScript fingerprint spoofing
// Provides properties that match a real browser to avoid detection.

/// Get a navigator object as a JSON-like string for JS injection
pub fn get_navigator() -> String {
    r#"{"webdriver":false,"plugins":["PDF Viewer","Chrome PDF Viewer"],"languages":["en-US","en"],"platform":"Linux x86_64","vendor":"Google Inc.","maxTouchPoints":0,"hardwareConcurrency":8,"deviceMemory":8}"#.to_string()
}

/// navigator properties as a JavaScript object literal
pub fn navigator_js() -> String {
    r#"
navigator = {
    platform: "Linux x86_64",
    userAgent: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    language: "en-US",
    languages: ["en-US", "en"],
    vendor: "Google Inc.",
    appVersion: "5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    appName: "Netscape",
    appCodeName: "Mozilla",
    hardwareConcurrency: 8,
    deviceMemory: 8,
    maxTouchPoints: 0,
    webdriver: false,
    plugins: [
        { name: "PDF Viewer", filename: "internal-pdf-viewer" },
        { name: "Chrome PDF Viewer", filename: "internal-pdf-viewer" },
        { name: "Native Client", filename: "internal-nacl-plugin" },
    ],
    mimeTypes: [
        { type: "application/pdf", description: "Portable Document Format", suffixes: "pdf" },
    ],
    cookieEnabled: true,
    onLine: true,
    connection: {
        effectiveType: "4g",
        rtt: 50,
        downlink: 10,
        saveData: false,
    },
};
"#.to_string()
}

/// window properties for fingerprint spoofing
pub fn window_properties_js() -> String {
    r#"
window.navigator = navigator;
window.screen = {
    width: 1920,
    height: 1080,
    availWidth: 1920,
    availHeight: 1040,
    colorDepth: 24,
    pixelDepth: 24,
};
window.innerWidth = 1920;
window.innerHeight = 1080;
window.outerWidth = 1920;
window.outerHeight = 1040;
window.devicePixelRatio = 1;
window.crypto = {
    randomUUID: function() {
        return "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, function(c) {
            var r = Math.random() * 16 | 0, v = c == "x" ? r : (r & 0x3 | 0x8);
            return v.toString(16);
        });
    },
};
window.performance = {
    timing: {
        navigationStart: 0,
        loadEventEnd: 1000,
    },
    now: function() { return Date.now(); },
};
"#.to_string()
}

/// Screen properties
pub fn screen_properties_js() -> String {
    r#"screen = {
    width: 1920,
    height: 1080,
    availWidth: 1920,
    availHeight: 1040,
    colorDepth: 24,
    pixelDepth: 24,
    orientation: {
        type: "landscape-primary",
        angle: 0,
    },
}"#.to_string()
}

/// Webdriver check bypass
///
/// The runtime provides Object.getOwnPropertyDescriptor as a native that
/// reports 'webdriver' as { value: false, configurable: true, writable: true },
/// and the navigator injection sets navigator.webdriver = false. Detection
/// scripts reading either path see a clean Chrome.
///
/// The old version did two things that exploded on every page:
///   delete navigator.webdriver;          — `delete` is not a keyword in our
///                                           lexer, so this parsed as junk
///   Object.getOwnPropertyDescriptor       — Object was not a global, so the
///                                           Var lookup returned Nil and the
///                                           property access panicked with
///                                           "Cannot read property
///                                           'getOwnPropertyDescriptor' of
///                                           undefined" (caught by
///                                           catch_unwind, which silently
///                                           stopped all script execution).
pub fn webdriver_bypass_js() -> String {
    r#"
// Webdriver bypass: navigator.webdriver is false from the navigator
// injection, and Object.getOwnPropertyDescriptor(navigator, 'webdriver')
// reports { value: false, ... } from the runtime native. No override
// needed; keep the property shape detection scripts probe for.
Object.getOwnPropertyDescriptor = Object.getOwnPropertyDescriptor;
"#.to_string()
}

/// Chrome object for chrome.* API detection bypass
pub fn chrome_object_js() -> String {
    r#"
chrome = {
    runtime: {
        id: undefined,
        onMessage: { addListener: function() {} },
        sendMessage: function() {},
        connect: function() { return {}; },
    },
};
"#.to_string()
}

/// Full fingerprint injection script
pub fn full_injection_script(profile: &str) -> String {
    let mut script = String::new();

    match profile {
        "chrome_120" | "Chrome120Linux" => {
            script.push_str(&navigator_js());
            script.push_str(&window_properties_js());
            script.push_str(&screen_properties_js());
            script.push_str(&webdriver_bypass_js());
            script.push_str(&chrome_object_js());
        }
        "firefox_121" | "Firefox121Linux" => {
            script.push_str(&firefox_navigator_js());
            script.push_str(&firefox_window_properties_js());
            script.push_str(&webdriver_bypass_js());
        }
        _ => {
            // Unknown profile: fall back to Chrome defaults (the most
            // common fingerprint target). If Brian adds a new profile,
            // it should appear in this match arm, not the fallback.
            script.push_str(&navigator_js());
            script.push_str(&window_properties_js());
        }
    }

    script
}

/// Firefox-specific navigator properties
fn firefox_navigator_js() -> String {
    r#"
navigator = {
    platform: "Linux x86_64",
    userAgent: "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0",
    language: "en-US",
    languages: ["en-US", "en"],
    vendor: "",
    appVersion: "5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0",
    appName: "Netscape",
    appCodeName: "Mozilla",
    hardwareConcurrency: 8,
    deviceMemory: 8,
    maxTouchPoints: 0,
    webdriver: false,
    cookieEnabled: true,
    onLine: true,
};
"#.to_string()
}

/// Firefox-specific window properties
fn firefox_window_properties_js() -> String {
    r#"
window.navigator = navigator;
window.screen = {
    width: 1920,
    height: 1080,
    availWidth: 1920,
    availHeight: 1040,
    colorDepth: 24,
    pixelDepth: 24,
};
window.innerWidth = 1920;
window.innerHeight = 1080;
"#.to_string()
}
