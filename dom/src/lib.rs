// WebSlither DOM module — HTML/CSS parser
// Re-exports the public API of the DOM module.

// Public modules — re-exported for external use:
// - node: DomNode, NodeType, Attribute types
// - parser: HTML parsing (parse_html)
// - tree: DOM traversal (extract_text, find_links, find_forms, etc.)
// - selector: CSS selector matching (find_elements)
// - text: structured text extraction (extract_structured_text)

pub mod node;
pub mod parser;
pub mod tree;
pub mod selector;
pub mod text;

/// Single source of truth for the DOM nesting depth cap. CodeQC round 5
/// ERROR A: the parser used to recurse on the CALLER's thread (~2 KB native
/// stack per element level in debug), so this cap was only reachable on an
/// >=8 MB caller — on a 2 MB caller (the Rust default for spawned and
/// libtest threads) parsing SIGSEGV-aborted at ~2_000 nested elements.
/// The builder is now iterative (dom/src/parser.rs: explicit heap frame
/// stack, O(1) native stack in tree depth), so the cap is meaningful on any
/// caller stack; Page::new_from_parts additionally runs parse + extract on a
/// dom-owned thread of PARSE_STACK_SIZE. The tree.rs/text.rs/selector.rs
/// walkers still recurse but stop at WALK_DEPTH = MAX_DOM_DEPTH + 1 at
/// ~0.4 KB per level (~1.2 MB), which fits a 2 MB caller with margin.
/// Measured history: the earlier 5_000 parser cap still SIGSEGV-aborted on
/// amazon.com's real DOM; an uncapped recursion died on adversarially
/// nested HTML at ~15-20K elements. Defined once here so parser.rs and
/// tree.rs cannot diverge again (CodeQC round 3 WARNING: they carried
/// independent 3_000/5_000 constants with the same name).
pub const MAX_DOM_DEPTH: usize = 3_000;

/// Stack size for the dom-owned thread that runs HTML parse + tree extraction
/// (Page::new_from_parts). Mirrors js::engine::EVAL_STACK_SIZE: the library
/// controls the stack the recursive DOM walkers run on, instead of inheriting
/// whatever stack Browser::fetch's caller happened to have (CodeQC round 5
/// ERROR A). 8 MB fits the WALK_DEPTH = 3_001 walker levels at ~0.4 KB each
/// (~1.2 MB) plus the ureq/HTTP frames with wide margin.
pub const PARSE_STACK_SIZE: usize = 8 * 1024 * 1024;

/// Depth guard for every recursive DOM walker (tree.rs, text.rs,
/// selector.rs). The parser flattens content deeper than MAX_DOM_DEPTH into
/// the capped level, so walks must scan one level PAST the cap or the
/// flattened content is silently dropped. Walkers cost ~0.4 KB of native
/// stack per level in debug builds; 3_001 levels is ~1.2 MB, which fits a
/// 2 MB caller thread (CodeQC round 5 ERROR A: the walkers used to run
/// unbounded on whatever stack called Browser::fetch — text.rs and
/// selector.rs had NO depth guard at all).
pub const WALK_DEPTH: usize = MAX_DOM_DEPTH + 1;
