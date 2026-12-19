//! Internal `cfg` macros that bundle feature gates with matching docs.rs
//! `doc(cfg(...))` attributes so tier predicates stay in lockstep.

/// Items that require an allocator (`std`, `alloc`, or `no-atomic`).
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

/// Items gated on the optional `cower` feature (available on bare `no_std`).
macro_rules! cfg_cower {
  ($($item:item)*) => {
    $(
      #[cfg(feature = "cower")]
      #[cfg_attr(docsrs, doc(cfg(feature = "cower")))]
      $item
    )*
  };
}

/// Items requiring both `cower` and an allocator (`std`, `alloc`, or `no-atomic`).
macro_rules! cfg_cower_heap {
  ($($item:item)*) => {
    $(
      #[cfg(all(
        feature = "cower",
        any(feature = "std", feature = "alloc", feature = "no-atomic")
      ))]
      #[cfg_attr(
        docsrs,
        doc(cfg(all(
          feature = "cower",
          any(feature = "std", feature = "alloc", feature = "no-atomic")
        )))
      )]
      $item
    )*
  };
}
