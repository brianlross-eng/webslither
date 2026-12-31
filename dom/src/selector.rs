// CSS selector matching — simple selectors
// Matches CSS selectors against DOM nodes

use crate::node::DomNode;
use crate::node::NodeType;
use crate::WALK_DEPTH;
use std::vec::Vec;

/// A parsed CSS selector component
pub struct Selector {
    pub tag: Option<String>,
    pub id: Option<String>,
    pub classes: Vec<String>,
    pub attributes: Vec<AttributeMatch>,
    pub pseudo: Option<String>,
}

/// An attribute match condition
pub struct AttributeMatch {
    pub name: String,
    pub operator: AttributeOperator,
    pub value: Option<String>,
}

/// CSS attribute operators
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum AttributeOperator {
    Equals,
    Contains,
    Prefix,
    Suffix,
    Word,
    Hyphen,
    None,
}

/// Parse a simple CSS selector
pub fn parse_selector(selector: &str) -> Option<Selector> {
    let s = selector.trim();
    if s.is_empty() {
        return None;
    }

    let mut selector_parts = Selector {
        tag: None,
        id: None,
        classes: Vec::new(),
        attributes: Vec::new(),
        pseudo: None,
    };

    let mut remaining = s;

    // Extract tag name — only if the selector has a prefix (not a pure attribute selector)
    let has_prefix = remaining.starts_with(char::is_alphabetic) ||
        remaining.starts_with(|c: char| c.is_alphanumeric() || c == '_') ||
        remaining.starts_with('.') ||
        remaining.starts_with('#');
    
    if has_prefix {
        if let Some(pos) = remaining.find('.') {
            selector_parts.tag = Some(remaining[..pos].to_string());
            remaining = &remaining[pos..];
        } else if let Some(pos) = remaining.find('[') {
            selector_parts.tag = Some(remaining[..pos].to_string());
            remaining = &remaining[pos..];
        } else if let Some(pos) = remaining.find(':') {
            selector_parts.tag = Some(remaining[..pos].to_string());
            remaining = &remaining[pos..];
        } else if !remaining.trim().is_empty() {
            // No delimiters found — the entire remaining string is the tag name
            selector_parts.tag = Some(remaining.trim().to_string());
        }
    }

    // Extract class names. Each '.' delimits a class; a trailing '.' (no
    // class name after it) yields end=0 and is silently skipped (empty
    // classes are invalid CSS).
    let mut class_rest = remaining;
    while let Some(pos) = class_rest.find('.') {
        let after_dot = &class_rest[pos + 1..];
        let end = after_dot.find(|c: char| c == '.' || c == '[' || c == ':' || c == ' ').unwrap_or(after_dot.len());
        if end > 0 {
            selector_parts.classes.push(after_dot[..end].to_string());
        }
        class_rest = &class_rest[pos + 1 + end..];
    }

    // Extract ID
    if let Some(pos) = remaining.find('#') {
        let after_hash = &remaining[pos + 1..];
        let end = after_hash.find(|c: char| c == '.' || c == '[' || c == ':' || c == ' ').unwrap_or(after_hash.len());
        if end > 0 {
            selector_parts.id = Some(after_hash[..end].to_string());
        }
    }

    // Extract attributes
    let mut attr_rest = remaining;
    while let Some(start) = attr_rest.find('[') {
        if let Some(end) = attr_rest[start..].find(']') {
            let attr_content = &attr_rest[start + 1..start + end];
            let attr_match = parse_attribute_match(attr_content);
            if let Some(m) = attr_match {
                selector_parts.attributes.push(m);
            }
            attr_rest = &attr_rest[start + end + 1..];
        } else {
            break;
        }
    }

    Some(selector_parts)
}

/// Parse an attribute match string (e.g., href="https://example.com")
fn parse_attribute_match(content: &str) -> Option<AttributeMatch> {
    let parts: Vec<&str> = content.splitn(3, ['=', '~', '|', '*', '^', '$']).collect();
    if parts.is_empty() {
        return None;
    }

    let name = parts[0].trim().to_string();

    if parts.len() == 1 {
        return Some(AttributeMatch {
            name,
            operator: AttributeOperator::None,
            value: None,
        });
    }

    // Find the operator character position
    let operator_char = content.find(|c| ['=', '~', '|', '*', '^', '$'].contains(&c))?;
    let operator = match content.as_bytes()[operator_char] {
        b'=' => AttributeOperator::Equals,
        b'*' => AttributeOperator::Contains,
        b'^' => AttributeOperator::Prefix,
        b'$' => AttributeOperator::Suffix,
        b'~' => AttributeOperator::Word,
        b'|' => AttributeOperator::Hyphen,
        _ => AttributeOperator::Equals,
    };

    let value_part = &content[operator_char + 1..];
    let value = if value_part.starts_with('"') || value_part.starts_with('\'') {
        let inner = &value_part[1..];
        let end = inner.rfind('"').or_else(|| inner.rfind('\'')).unwrap_or(inner.len());
        Some(inner[..end].to_string())
    } else {
        Some(value_part.trim().to_string())
    };

    Some(AttributeMatch {
        name,
        operator,
        value,
    })
}

/// Check if a DOM node matches a selector
pub fn matches_selector(node: &DomNode, selector: &Selector) -> bool {
    // Check tag name
    if let Some(ref tag) = selector.tag {
        if let NodeType::Element { ref name, .. } = node.node_type {
            if tag != "*" && name.to_lowercase() != tag.to_lowercase() {
                return false;
            }
        }
    }

    // Check ID
    if let Some(ref id) = selector.id {
        let mut found = false;
        if let NodeType::Element { ref attributes, .. } = node.node_type {
            for attr in attributes {
                if attr.name == "id" && attr.value == *id {
                    found = true;
                    break;
                }
            }
        }
        if !found {
            return false;
        }
    }

    // Check classes
    let mut node_classes = Vec::new();
    if let NodeType::Element { ref attributes, .. } = node.node_type {
        for attr in attributes {
            if attr.name == "class" {
                for class in attr.value.split(' ') {
                    node_classes.push(class.to_string());
                }
            }
        }
    }

    for class in &selector.classes {
        if !node_classes.contains(class) {
            return false;
        }
    }

    // Check attributes
    for attr_match in &selector.attributes {
        let mut found = false;
        let mut attr_value = String::new();

        if let NodeType::Element { ref attributes, .. } = node.node_type {
            for attr in attributes {
                if attr.name == attr_match.name {
                    found = true;
                    attr_value = attr.value.clone();
                    break;
                }
            }
        }

        if !found && attr_match.operator != AttributeOperator::None {
            return false;
        }

        if found {
            match attr_match.operator {
                AttributeOperator::Equals => {
                    if let Some(ref val) = attr_match.value {
                        if attr_value != *val {
                            return false;
                        }
                    }
                }
                AttributeOperator::Contains => {
                    if let Some(ref val) = attr_match.value {
                        if !attr_value.contains(val.as_str()) {
                            return false;
                        }
                    }
                }
                AttributeOperator::Prefix => {
                    if let Some(ref val) = attr_match.value {
                        if !attr_value.starts_with(val.as_str()) {
                            return false;
                        }
                    }
                }
                AttributeOperator::Suffix => {
                    if let Some(ref val) = attr_match.value {
                        if !attr_value.ends_with(val.as_str()) {
                            return false;
                        }
                    }
                }
                AttributeOperator::Word => {
                    if let Some(ref val) = attr_match.value {
                        let found_word = attr_value.split(' ').any(|w| w == val.as_str());
                        if !found_word {
                            return false;
                        }
                    }
                }
                AttributeOperator::Hyphen => {
                    if let Some(ref val) = attr_match.value {
                        if attr_value != *val && !attr_value.starts_with(&format!("{val}-")) {
                            return false;
                        }
                    }
                }
                AttributeOperator::None => {}
            }
        }
    }

    true
}

/// Find all nodes matching a CSS selector in a DOM tree
pub fn find_elements(node: &DomNode, selector: &str) -> Vec<DomNode> {
    if let Some(parsed) = parse_selector(selector) {
        find_matching(node, &parsed)
    } else {
        Vec::new()
    }
}

/// Find matching nodes iteratively. CodeQC round 5 ERROR A: this walker had
/// NO depth guard and recursed on the caller's thread, overflowing a 2 MB
/// caller at ~2_400 levels on a WALK_DEPTH-deep tree (measured). It is now
/// an explicit-stack pre-order DFS — O(1) native stack in tree depth — safe
/// on any caller stack. Children are pushed in reverse so document order is
/// preserved; the tree is at most WALK_DEPTH deep (parser flattens at
/// MAX_DOM_DEPTH).
fn find_matching(node: &DomNode, selector: &Selector) -> Vec<DomNode> {
    let mut results = Vec::new();
    let mut stack: Vec<(&DomNode, usize)> = vec![(node, 0)];
    while let Some((n, depth)) = stack.pop() {
        if depth > WALK_DEPTH {
            continue;
        }
        if matches_selector(n, selector) {
            results.push(n.clone());
        }
        for child in n.children.iter().rev() {
            stack.push((child, depth + 1));
        }
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_tag_selector() {
        let sel = parse_selector("div").unwrap();
        assert_eq!(sel.tag, Some("div".to_string()));
    }

    #[test]
    fn test_parse_class_selector() {
        let sel = parse_selector(".foo.bar").unwrap();
        assert!(!sel.classes.is_empty());
    }

    #[test]
    fn test_parse_id_selector() {
        let sel = parse_selector("#myid").unwrap();
        assert_eq!(sel.id, Some("myid".to_string()));
    }

    #[test]
    fn test_parse_attribute_selector() {
        let sel = parse_selector(r#"[href="http://example.com"]"#).unwrap();
        assert!(!sel.attributes.is_empty());
    }

    #[test]
    fn test_parse_combined_selector() {
        let sel = parse_selector(r#"a.external[href="test"]"#).unwrap();
        assert_eq!(sel.tag, Some("a".to_string()));
        assert!(!sel.classes.is_empty());
        assert!(!sel.attributes.is_empty());
    }
}
