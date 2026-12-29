// DOM tree utilities — text extraction, link finding, form finding
// These operations traverse the DOM tree to extract structured data.

use crate::node::{DomNode, NodeType};
use crate::WALK_DEPTH;
use std::vec::Vec;

/// Block-level tags that contribute a newline to extracted text. Hoisted to
/// a const so the iterative walkers do not rebuild a 22-element array per
/// node.
const BLOCK_ELEMENTS: [&str; 22] = [
    "div", "span", "p", "h1", "h2", "h3", "h4", "h5", "h6", "ul", "ol", "li",
    "table", "tr", "td", "th", "header", "footer", "nav", "main", "section",
    "article",
];

/// Maximum DOM depth for the extractor walks (text, links, forms, fields,
/// headings, paragraphs) is the crate-wide WALK_DEPTH (dom/src/lib.rs) —
/// MAX_DOM_DEPTH + 1, the same cap the parser enforces plus the one level of
/// flattened content, so the walks can never out-depth the tree the parser
/// built. CodeQC round 5 ERROR A: these walks used to recurse on the
/// caller's thread; the full extract_structured_text chain overflowed a 2 MB
/// caller at ~2_400 levels (measured, dom/examples/walker_probe.rs). They are
/// now iterative with an explicit heap frame stack — O(1) native stack in tree
/// depth — so they are safe on any caller stack regardless of WALK_DEPTH.
/// WALK_DEPTH is crate-wide so tree.rs, text.rs and selector.rs cannot
/// diverge (CodeQC round 5 found text.rs and selector.rs with NO guard).

/// Extract visible text from a DOM tree (headings, paragraphs, lists, etc.)
pub fn extract_text(node: &DomNode) -> String {
    let mut text = String::new();
    // Iterative pre-order DFS. Children are pushed in reverse so the first
    // child is popped (and processed) first, preserving document order.
    let mut stack: Vec<(&DomNode, usize)> = vec![(node, 0)];
    while let Some((n, depth)) = stack.pop() {
        if depth > WALK_DEPTH {
            continue;
        }
        match &n.node_type {
            NodeType::Text(content) => {
                text.push_str(content);
            }
            NodeType::Comment(_) => {}
            NodeType::Element { name, .. } => {
                if BLOCK_ELEMENTS.contains(&name.as_str()) {
                    text.push('\n');
                }
                for child in n.children.iter().rev() {
                    stack.push((child, depth + 1));
                }
            }
            NodeType::DocumentType(_) => {}
            NodeType::ProcessingInstruction(_) => {}
        }
    }
    text
}

/// Find all links in a DOM tree
pub fn find_links(node: &DomNode) -> Vec<Link> {
    let mut links = Vec::new();
    let mut stack: Vec<(&DomNode, usize)> = vec![(node, 0)];
    while let Some((n, depth)) = stack.pop() {
        if depth > WALK_DEPTH {
            continue;
        }
        if let NodeType::Element { ref name, ref attributes } = n.node_type {
            if name == "a" {
                let mut href = String::new();
                for attr in attributes.iter() {
                    if attr.name == "href" {
                        href = attr.value.clone();
                    }
                }
                let link_text = extract_text(n);
                let is_external = href.starts_with("http://") || href.starts_with("https://");
                if !href.is_empty() {
                    links.push(Link { href, text: link_text, is_external });
                }
            }
        }
        for child in n.children.iter().rev() {
            stack.push((child, depth + 1));
        }
    }
    links
}

/// Find all form fields in a DOM tree
pub fn find_forms(node: &DomNode) -> Vec<Form> {
    let mut forms = Vec::new();
    let mut stack: Vec<(&DomNode, usize)> = vec![(node, 0)];
    while let Some((n, depth)) = stack.pop() {
        if depth > WALK_DEPTH {
            continue;
        }
        if let NodeType::Element { ref name, ref attributes } = n.node_type {
            if name == "form" {
                let mut action = String::new();
                let mut method = "GET".to_string();
                for attr in attributes.iter() {
                    if attr.name == "action" {
                        action = attr.value.clone();
                    }
                    if attr.name == "method" {
                        method = attr.value.clone();
                    }
                }
                let fields = find_form_fields(n);
                forms.push(Form { action, method, fields });
            }
        }
        for child in n.children.iter().rev() {
            stack.push((child, depth + 1));
        }
    }
    forms
}

/// Find form fields within a form
pub fn find_form_fields(node: &DomNode) -> Vec<FieldInfo> {
    let mut fields = Vec::new();
    let mut stack: Vec<(&DomNode, usize)> = vec![(node, 0)];
    while let Some((n, depth)) = stack.pop() {
        if depth > WALK_DEPTH {
            continue;
        }
        if let NodeType::Element { ref name, ref attributes } = n.node_type {
            let tag = name.clone();
            if tag == "input" || tag == "textarea" || tag == "select" {
                let mut field_name = String::new();
                let mut field_value = String::new();
                let mut field_type = "text".to_string();
                for attr in attributes.iter() {
                    if attr.name == "name" {
                        field_name = attr.value.clone();
                    }
                    if attr.name == "value" {
                        field_value = attr.value.clone();
                    }
                    if attr.name == "type" {
                        field_type = attr.value.clone();
                    }
                }
                fields.push(FieldInfo { name: field_name, value: field_value, tag, field_type });
            }
        }
        for child in n.children.iter().rev() {
            stack.push((child, depth + 1));
        }
    }
    fields
}

/// Extract headings from a DOM tree
pub fn extract_headings(node: &DomNode) -> Vec<HeadingInfo> {
    let mut headings = Vec::new();
    let mut stack: Vec<(&DomNode, usize)> = vec![(node, 0)];
    while let Some((n, depth)) = stack.pop() {
        if depth > WALK_DEPTH {
            continue;
        }
        if let NodeType::Element { name, .. } = &n.node_type {
            if let Some('h') = name.chars().next() {
                if name.len() == 2 {
                    if let Some(level_num) = match name.as_bytes()[1] {
                        b'1' => Some(1u8),
                        b'2' => Some(2u8),
                        b'3' => Some(3u8),
                        b'4' => Some(4u8),
                        b'5' => Some(5u8),
                        b'6' => Some(6u8),
                        _ => None,
                    } {
                        let text = extract_text(n);
                        if !text.is_empty() {
                            headings.push(HeadingInfo { level: level_num, text });
                        }
                    }
                }
            }
        }
        for child in n.children.iter().rev() {
            stack.push((child, depth + 1));
        }
    }
    headings
}

/// Extract paragraphs from a DOM tree
pub fn extract_paragraphs(node: &DomNode) -> Vec<String> {
    let mut paragraphs = Vec::new();
    let mut stack: Vec<(&DomNode, usize)> = vec![(node, 0)];
    while let Some((n, depth)) = stack.pop() {
        if depth > WALK_DEPTH {
            continue;
        }
        if let NodeType::Element { name, .. } = &n.node_type {
            if name == "p" {
                let text = extract_text(n);
                if !text.is_empty() {
                    paragraphs.push(text);
                }
            }
        }
        for child in n.children.iter().rev() {
            stack.push((child, depth + 1));
        }
    }
    paragraphs
}

/// Find elements by tag name
pub fn find_by_tag<'a>(node: &'a DomNode, tag: &'a str) -> Vec<&'a DomNode> {
    let mut results = Vec::new();
    let mut stack: Vec<(&'a DomNode, usize)> = vec![(node, 0)];
    while let Some((n, depth)) = stack.pop() {
        if depth > WALK_DEPTH {
            continue;
        }
        if let NodeType::Element { name, .. } = &n.node_type {
            if name == tag {
                results.push(n);
            }
        }
        for child in n.children.iter().rev() {
            stack.push((child, depth + 1));
        }
    }
    results
}

// ============================================================================
// Data types for DOM operations
// ============================================================================

/// A link found in the DOM
pub struct Link {
    pub href: String,
    pub text: String,
    pub is_external: bool,
}

/// A form found in the DOM
pub struct Form {
    pub action: String,
    pub method: String,
    pub fields: Vec<FieldInfo>,
}

/// A form field
pub struct FieldInfo {
    pub name: String,
    pub value: String,
    pub tag: String,
    pub field_type: String,
}

/// A heading found in the DOM
pub struct HeadingInfo {
    pub level: u8,
    pub text: String,
}