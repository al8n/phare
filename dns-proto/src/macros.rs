//! Internal `cfg` macros that bundle feature gates with matching docs.rs
//! `doc(cfg(...))` attributes so tier predicates stay in lockstep.

/// Items that require an allocator (`std`, `alloc`, or `no-atomic`).
#[allow(unused_macros)]
macro_rules! cfg_heap {
  ($($item:item)*) => {
    $(
      #[cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
      #[cfg_attr(
        docsrs,
        doc(cfg(any(feature = "std", feature = "alloc", feature = "no-atomic")))
      )]
      $item
    )*
  };
}
