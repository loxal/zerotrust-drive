// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

//! The ids of all earlier saves. They prove which of two states of a store is
//! older, without the old files. See `docs/store-format-v4.md`.

use std::collections::HashSet;
use std::io;

use super::saves::{ObjectRef, SaveId, SaveWriter};
use super::wire::{self, wire_struct};
use super::{FORMAT_VERSION, Objects, io_invalid};

const IDS_PER_PAGE: u64 = 256;
const PAGES_PER_PAGE: u64 = 64;

type Id = [u8; 16];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct History {
    /// The latest ids, oldest first, fewer than a page.
    recent: Vec<Id>,
    /// For each level, the pages that no higher page contains yet.
    pages: Vec<Vec<ObjectRef>>,
}

wire_struct!(History {
    recent: Vec<Id>,
    pages: Vec<Vec<ObjectRef>>,
});

struct PageHeader {
    version: u32,
    level: u8,
    number: u64,
}

wire_struct!(PageHeader {
    version: u32,
    level: u8,
    number: u64,
});

struct IdPage {
    header: PageHeader,
    ids: Vec<Id>,
}

wire_struct!(IdPage {
    header: PageHeader,
    ids: Vec<Id>,
});

struct BranchPage {
    header: PageHeader,
    pages: Vec<ObjectRef>,
}

wire_struct!(BranchPage {
    header: PageHeader,
    pages: Vec<ObjectRef>,
});

#[derive(Debug)]
enum Page {
    Ids(Vec<Id>),
    Pages(Vec<ObjectRef>),
}

impl Page {
    fn read(objects: &dyn Objects, level: u8, number: u64, at: &ObjectRef) -> io::Result<Self> {
        let bytes = objects.read(at)?;
        let (header, page) = if level == 0 {
            let page: IdPage = wire::from_bytes(&bytes)?;
            (page.header, Self::Ids(page.ids))
        } else {
            let page: BranchPage = wire::from_bytes(&bytes)?;
            (page.header, Self::Pages(page.pages))
        };
        let complete = match &page {
            Self::Ids(ids) => ids.len() as u64 == IDS_PER_PAGE,
            Self::Pages(pages) => pages.len() as u64 == PAGES_PER_PAGE,
        };
        if !complete
            || header.version != FORMAT_VERSION
            || header.level != level
            || header.number != number
        {
            return Err(io_invalid(format!(
                "history page {number} of level {level} is malformed"
            )));
        }
        Ok(page)
    }
}

/// How many pages of level 0 one page of `level` covers. `None` if that is
/// more than there can be.
fn span(level: usize) -> Option<u64> {
    PAGES_PER_PAGE.checked_pow(level.try_into().ok()?)
}

impl History {
    /// Checks that the lists have the lengths that save `number` needs.
    pub(super) fn check(&self, number: u64) -> io::Result<()> {
        let earlier = number
            .checked_sub(1)
            .ok_or_else(|| io_invalid("save number 0 does not exist"))?;
        let mut rest = earlier / IDS_PER_PAGE;
        let mut valid = self.recent.len() as u64 == earlier % IDS_PER_PAGE;
        for pages in &self.pages {
            valid &= rest > 0 && pages.len() as u64 == rest % PAGES_PER_PAGE;
            rest /= PAGES_PER_PAGE;
        }
        if valid && rest == 0 {
            Ok(())
        } else {
            Err(io_invalid(format!(
                "the history of save {number} has the wrong length"
            )))
        }
    }

    /// The history of the save after `save`, whose own history is `self`.
    pub(super) fn after(&self, save: &SaveId, writer: &mut SaveWriter<'_>) -> io::Result<Self> {
        let mut next = self.clone();
        next.recent.push(save.id);
        if (next.recent.len() as u64) < IDS_PER_PAGE {
            return Ok(next);
        }
        let mut number = save.number / IDS_PER_PAGE - 1;
        let mut page = writer.append(&wire::to_bytes(&IdPage {
            header: PageHeader {
                version: FORMAT_VERSION,
                level: 0,
                number,
            },
            ids: std::mem::take(&mut next.recent),
        }))?;
        for level in 0.. {
            if next.pages.len() == level {
                next.pages.push(Vec::new());
            }
            next.pages[level].push(page);
            if (next.pages[level].len() as u64) < PAGES_PER_PAGE {
                break;
            }
            number /= PAGES_PER_PAGE;
            page = writer.append(&wire::to_bytes(&BranchPage {
                header: PageHeader {
                    version: FORMAT_VERSION,
                    level: level as u8 + 1,
                    number,
                },
                pages: std::mem::take(&mut next.pages[level]),
            }))?;
        }
        Ok(next)
    }

    /// Every page that is not inside another one, with its level and number.
    fn top_pages(&self, number: u64) -> impl Iterator<Item = (u8, u64, ObjectRef)> {
        let id_pages = (number - 1) / IDS_PER_PAGE;
        self.pages
            .iter()
            .enumerate()
            .flat_map(move |(level, pages)| {
                let end = span(level).map_or(0, |span| id_pages / span);
                (end - pages.len() as u64..)
                    .zip(pages)
                    .map(move |(number, page)| (level as u8, number, *page))
            })
    }

    /// Calls `visit` for every history page that save `number` needs.
    pub(super) fn visit(
        &self,
        objects: &dyn Objects,
        number: u64,
        visit: &mut dyn FnMut(ObjectRef) -> io::Result<()>,
    ) -> io::Result<()> {
        fn below(
            objects: &dyn Objects,
            level: u8,
            number: u64,
            page: ObjectRef,
            visit: &mut dyn FnMut(ObjectRef) -> io::Result<()>,
        ) -> io::Result<()> {
            visit(page)?;
            if level > 0
                && let Page::Pages(children) = Page::read(objects, level, number, &page)?
            {
                objects.will_need(&mut children.iter().map(|page| page.save))?;
                for (child, page) in (number * PAGES_PER_PAGE..).zip(children) {
                    below(objects, level - 1, child, page, visit)?;
                }
            }
            Ok(())
        }
        objects.will_need(&mut self.pages.iter().flatten().map(|page| page.save))?;
        for (level, number, page) in self.top_pages(number) {
            below(objects, level, number, page, visit)?;
        }
        Ok(())
    }

    /// Copies every page out of `victims`.
    pub(super) fn relocate(
        &mut self,
        number: u64,
        victims: &HashSet<SaveId>,
        writer: &mut SaveWriter<'_>,
    ) -> io::Result<()> {
        fn moved(
            victims: &HashSet<SaveId>,
            writer: &mut SaveWriter<'_>,
            level: u8,
            number: u64,
            page: ObjectRef,
        ) -> io::Result<ObjectRef> {
            let mut changed = victims.contains(&page.save);
            if level == 0 {
                if !changed {
                    return Ok(page);
                }
                let bytes = writer.saves().read(&page)?;
                return writer.append(&bytes);
            }
            let Page::Pages(mut children) = Page::read(writer.saves(), level, number, &page)?
            else {
                return Err(io_invalid("a history page has the wrong kind"));
            };
            for (child, page) in (number * PAGES_PER_PAGE..).zip(&mut children) {
                let after = moved(victims, writer, level - 1, child, *page)?;
                changed |= after != *page;
                *page = after;
            }
            if !changed {
                return Ok(page);
            }
            writer.append(&wire::to_bytes(&BranchPage {
                header: PageHeader {
                    version: FORMAT_VERSION,
                    level,
                    number,
                },
                pages: children,
            }))
        }
        let pages: Vec<_> = self.top_pages(number).collect();
        let mut after = Vec::with_capacity(pages.len());
        for (level, number, page) in pages {
            after.push(moved(victims, writer, level, number, page)?);
        }
        for (page, after) in self.pages.iter_mut().flatten().zip(after) {
            *page = after;
        }
        Ok(())
    }
}

/// Looks up ids in the history of one save.
pub(crate) struct HistoryReader<'h> {
    objects: &'h dyn Objects,
    head: SaveId,
    history: &'h History,
    /// The page that was read last, for each level.
    last: Vec<Option<(u64, Page)>>,
}

impl<'h> HistoryReader<'h> {
    pub(crate) fn new(objects: &'h dyn Objects, head: SaveId, history: &'h History) -> Self {
        Self {
            objects,
            head,
            history,
            last: Vec::new(),
        }
    }

    fn page(&mut self, level: usize, number: u64, at: &ObjectRef) -> io::Result<&Page> {
        if self.last.len() <= level {
            self.last.resize_with(level + 1, || None);
        }
        let last = &mut self.last[level];
        if !matches!(last, Some((known, _)) if *known == number) {
            *last = Some((number, Page::read(self.objects, level as u8, number, at)?));
        }
        match last {
            Some((_, page)) => Ok(page),
            None => Err(io_invalid("a history page is missing")),
        }
    }

    /// The id of save `number`. `None` if the head is not newer than that.
    pub(crate) fn id(&mut self, number: u64) -> io::Result<Option<Id>> {
        let missing = || io_invalid("the history has a gap");
        if number == 0 || number >= self.head.number {
            return Ok(None);
        }
        let (page, slot) = (
            (number - 1) / IDS_PER_PAGE,
            ((number - 1) % IDS_PER_PAGE) as usize,
        );
        let pages = (self.head.number - 1) / IDS_PER_PAGE;
        if page == pages {
            return self
                .history
                .recent
                .get(slot)
                .copied()
                .map(Some)
                .ok_or_else(missing);
        }
        // The lowest level whose list goes back far enough.
        let first_of = |level: usize| span(level + 1).map_or(0, |span| pages / span * span);
        let mut level = (0..self.history.pages.len())
            .find(|&level| page >= first_of(level))
            .ok_or_else(missing)?;
        let index = (page - first_of(level)) / span(level).ok_or_else(missing)?;
        let mut at = *self.history.pages[level]
            .get(index as usize)
            .ok_or_else(missing)?;
        while level > 0 {
            let below = span(level - 1).ok_or_else(missing)?;
            let number = page / (below * PAGES_PER_PAGE);
            let Page::Pages(children) = self.page(level, number, &at)? else {
                return Err(missing());
            };
            at = children[(page / below % PAGES_PER_PAGE) as usize];
            level -= 1;
        }
        match self.page(0, page, &at)? {
            Page::Ids(ids) => Ok(Some(ids[slot])),
            Page::Pages(_) => Err(missing()),
        }
    }

    /// Whether `save` is the head or one of the saves it was made from.
    pub(crate) fn includes(&mut self, save: &SaveId) -> io::Result<bool> {
        Ok(*save == self.head || self.id(save.number)? == Some(save.id))
    }
}

#[cfg(test)]
mod tests;
