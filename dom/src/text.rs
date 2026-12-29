// Text extraction utilities for DOM
// Extract structured content from DOM trees: headings, paragraphs, links, etc.

use crate::node::DomNode;
use crate::node::NodeType;
use crate::tree::{extract_text, find_links, find_forms, HeadingInfo};
use crate::WALK_DEPTH;
use std::vec::Vec;

/// Extract structured text content from a DOM tree
pub fn extract_structured_text(root: &DomNode) -> TextResult {
    let text = extract_text(root);
    let links = find_links(root);
    let forms = find_forms(root);
    let headings = extract_headings(root);
    let paragraphs = extract_paragraphs(root);
    let tables = extract_tables(root);
    let images = extract_images(root);
    let title = extract_title(root);

    TextResult {
        text,
        headings,
        paragraphs,
        links,
        forms,
        tables,
        images,
        title,
    }
}

/// Extract all headings from a DOM tree
pub fn extract_headings(node: &DomNode) -> Vec<HeadingInfo> {
    crate::tree::extract_headings(node)
}

// CodeQC round 5 ERROR A: these walkers used to recurse with NO depth guard
// on whatever thread called Browser::fetch, and even guarded they overflowed
// a 2 MB caller at ~2_400 levels (measured, dom/examples/walker_probe.rs).
// They are now iterative with an explicit heap frame stack — O(1) native
// stack in tree depth — so they are safe on any caller stack. The tree is at
// most WALK_DEPTH deep (the parser flattens at MAX_DOM_DEPTH); children are
// pushed in reverse so document order is preserved.

/// Extract all paragraphs from a DOM tree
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
                if !text.is_empty() && !text.trim().is_empty() {
                    paragraphs.push(text.trim().to_string());
                }
            }
        }
        for child in n.children.iter().rev() {
            stack.push((child, depth + 1));
        }
    }
    paragraphs
}

/// Extract all tables from a DOM tree
pub fn extract_tables(node: &DomNode) -> Vec<TableInfo> {
    let mut tables = Vec::new();
    let mut stack: Vec<(&DomNode, usize)> = vec![(node, 0)];
    while let Some((n, depth)) = stack.pop() {
        if depth > WALK_DEPTH {
            continue;
        }
        if let NodeType::Element { name, .. } = &n.node_type {
            if name == "table" {
                let mut headers = Vec::new();
                let mut rows = Vec::new();

                // Collect headers from thead or first row. The section
                // walk below is a bounded for-loop over a table's children,
                // not recursion, so table nesting does not add native stack.
                for child in &n.children {
                    if let NodeType::Element { name, .. } = &child.node_type {
                        if name == "thead" || name == "tbody" || name == "tfoot" || name == "table" {
                            for section_child in &child.children {
                                if let NodeType::Element { name, .. } = &section_child.node_type {
                                    if name == "tr" {
                                        for cell in &section_child.children {
                                            if let NodeType::Element { name, .. } = &cell.node_type {
                                                let cell_text = extract_text(cell);
                                                if name == "th" && !cell_text.is_empty() {
                                                    headers.push(cell_text.clone());
                                                }
                                                if name == "td" && !cell_text.is_empty() {
                                                    rows.last_mut().map(|row: &mut Vec<String>| row.push(cell_text));
                                                }
                                            }
                                        }
                                        if !rows.is_empty() && headers.is_empty() {
                                            headers = rows.pop().unwrap_or_default();
                                        }
                                    }
                                }
                            }
                        }
                        if name == "tr" {
                            let mut row_data = Vec::new();
                            for cell in &child.children {
                                let cell_text = extract_text(cell);
                                if !cell_text.is_empty() {
                                    row_data.push(cell_text);
                                }
                            }
                            if headers.is_empty() {
                                headers = row_data.clone();
                            } else {
                                rows.push(row_data);
                            }
                        }
                    }
                }

                tables.push(TableInfo { headers, rows });
            }
        }
        for child in n.children.iter().rev() {
            stack.push((child, depth + 1));
        }
    }
    tables
}

/// Extract all image URLs from a DOM tree
pub fn extract_images(node: &DomNode) -> Vec<String> {
    let mut images = Vec::new();
    let mut stack: Vec<(&DomNode, usize)> = vec![(node, 0)];
    while let Some((n, depth)) = stack.pop() {
        if depth > WALK_DEPTH {
            continue;
        }
        if let NodeType::Element { name, attributes } = &n.node_type {
            if name == "img" {
                for attr in attributes {
                    if attr.name == "src" && !attr.value.is_empty() {
                        images.push(attr.value.clone());
                        break;
                    }
                }
            }
        }
        for child in n.children.iter().rev() {
            stack.push((child, depth + 1));
        }
    }
    images
}

/// Get the page title from a DOM tree
pub fn extract_title(node: &DomNode) -> Option<String> {
    let mut stack: Vec<(&DomNode, usize)> = vec![(node, 0)];
    while let Some((n, depth)) = stack.pop() {
        if depth > WALK_DEPTH {
            continue;
        }
        if let NodeType::Element { name, .. } = &n.node_type {
            if name == "title" {
                let text = extract_text(n);
                if !text.is_empty() {
                    return Some(text);
                }
            }
        }
        for child in n.children.iter().rev() {
            stack.push((child, depth + 1));
        }
    }
    None
}

/// Get all meta tags from a DOM tree
pub fn extract_meta_tags(node: &DomNode) -> Vec<(String, String)> {
    let mut metas = Vec::new();
    let mut stack: Vec<(&DomNode, usize)> = vec![(node, 0)];
    while let Some((n, depth)) = stack.pop() {
        if depth > WALK_DEPTH {
            continue;
        }
        if let NodeType::Element { name, attributes } = &n.node_type {
            if name == "meta" {
                let mut name = String::new();
                let mut content = String::new();
                for attr in attributes {
                    if attr.name == "name" || attr.name == "property" {
                        name = attr.value.clone();
                    }
                    if attr.name == "content" {
                        content = attr.value.clone();
                    }
                }
                if !name.is_empty() && !content.is_empty() {
                    metas.push((name, content));
                }
            }
        }
        for child in n.children.iter().rev() {
            stack.push((child, depth + 1));
        }
    }
    metas
}

/// Count characters excluding whitespace
pub fn count_non_whitespace(text: &str) -> usize {
    text.chars().filter(|c| !c.is_whitespace()).count()
}

/// Truncate text to a maximum length with ellipsis
pub fn truncate_text(text: &str, max_len: usize) -> String {
    if text.len() <= max_len {
        text.to_string()
    } else {
        format!("{}...", &text[..max_len.saturating_sub(3)])
    }
}

/// Structured text result containing all extracted content
pub struct TextResult {
    pub text: String,
    pub headings: Vec<HeadingInfo>,
    pub paragraphs: Vec<String>,
    pub links: Vec<crate::tree::Link>,
    pub forms: Vec<crate::tree::Form>,
    pub tables: Vec<TableInfo>,
    pub images: Vec<String>,
    pub title: Option<String>,
}

/// A table found in the DOM
pub struct TableInfo {
    pub headers: Vec<String>,
    pub rows: Vec<Vec<String>>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_count_non_whitespace() {
        assert_eq!(count_non_whitespace("hello world"), 10);
        assert_eq!(count_non_whitespace("   "), 0);
    }

    #[test]
    fn test_truncate_text() {
        assert_eq!(truncate_text("hello", 10), "hello");
        assert_eq!(truncate_text("hello world", 8), "hello...");
    }
}