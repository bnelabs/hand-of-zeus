use crate::{patch::Patch, project::Annotation};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

const DEFAULT_CAPACITY: usize = 256;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum UndoAction {
    SetAnnotation {
        address: u64,
        before: Option<Annotation>,
        after: Option<Annotation>,
    },
    AddPatch {
        patch: Patch,
    },
    TogglePatch {
        id: u64,
        before: bool,
        after: bool,
    },
    RemovePatch {
        patch: Patch,
    },
    SetType {
        name: String,
        before: Option<String>,
        after: Option<String>,
    },
    SetLocalVar {
        func_addr: u64,
        slot: String,
        before_name: Option<String>,
        before_type: Option<String>,
        after_name: Option<String>,
        after_type: Option<String>,
    },
    Batch(Vec<UndoAction>),
}

/// Bounded reversible command history for workspace mutations.
#[derive(Clone, Debug)]
pub struct UndoStack {
    capacity: usize,
    undo: VecDeque<UndoAction>,
    redo: Vec<UndoAction>,
}

impl Default for UndoStack {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_CAPACITY)
    }
}

impl UndoStack {
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            undo: VecDeque::new(),
            redo: Vec::new(),
        }
    }

    pub fn push(&mut self, action: UndoAction) {
        if self.undo.len() == self.capacity {
            self.undo.pop_front();
        }
        self.undo.push_back(action);
        self.redo.clear();
    }

    pub fn can_undo(&self) -> bool {
        !self.undo.is_empty()
    }

    pub fn can_redo(&self) -> bool {
        !self.redo.is_empty()
    }

    pub fn undo(&mut self) -> Option<UndoAction> {
        let action = self.undo.pop_back()?;
        self.redo.push(action.clone());
        Some(action)
    }

    pub fn redo(&mut self) -> Option<UndoAction> {
        let action = self.redo.pop()?;
        self.undo.push_back(action.clone());
        Some(action)
    }

    pub fn clear(&mut self) {
        self.undo.clear();
        self.redo.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn undo_stack_tracks_and_truncates_history() {
        let mut stack = UndoStack::with_capacity(2);
        let a1 = UndoAction::TogglePatch {
            id: 1,
            before: true,
            after: false,
        };
        let a2 = UndoAction::TogglePatch {
            id: 2,
            before: false,
            after: true,
        };
        let a3 = UndoAction::TogglePatch {
            id: 3,
            before: true,
            after: false,
        };
        stack.push(a1);
        stack.push(a2.clone());
        stack.push(a3.clone());

        assert_eq!(stack.undo(), Some(a3.clone()));
        assert_eq!(stack.undo(), Some(a2.clone()));
        assert_eq!(stack.undo(), None);
        assert_eq!(stack.redo(), Some(a2));
        assert_eq!(stack.redo(), Some(a3));
        assert!(!stack.can_redo());
    }
}
