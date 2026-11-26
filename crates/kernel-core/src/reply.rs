//! Single-use reply rights for synchronous calls between protection domains.
//!
//! When a server receives a call it gains the right to answer that one call. The right names
//! the caller's slot, the caller's incarnation (`epoch`) and the endpoint the call arrived on.
//! A reply is delivered only if all three still describe what the caller is doing, so a server
//! that withholds a reply can never deliver it to a different domain that later reuses the
//! slot, nor to the same domain's next, unrelated call.

/// The right to answer one specific call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplyRight {
    /// Slot of the domain that made the call.
    pub client: usize,
    /// Incarnation of that slot when the call was made.
    pub client_epoch: u32,
    /// Endpoint the call was made on.
    pub ep_id: u32,
}

/// Reply rights held by each of `N` domain slots, plus each slot's incarnation counter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplyTable<const N: usize> {
    epoch: [u32; N],
    held: [Option<ReplyRight>; N],
}

impl<const N: usize> Default for ReplyTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> ReplyTable<N> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            epoch: [0; N],
            held: [None; N],
        }
    }

    /// Current incarnation of `slot`, or `None` if `slot` is out of range.
    #[must_use]
    pub fn epoch(&self, slot: usize) -> Option<u32> {
        self.epoch.get(slot).copied()
    }

    /// The right `server` currently holds, if any.
    #[must_use]
    pub fn held_by(&self, server: usize) -> Option<ReplyRight> {
        self.held.get(server).copied().flatten()
    }

    /// Whether `right` still names the live incarnation of its caller.
    #[must_use]
    pub fn is_current(&self, right: ReplyRight) -> bool {
        self.epoch(right.client) == Some(right.client_epoch)
    }

    /// Give `server` the right to answer `client`'s call on `ep_id`.
    ///
    /// Returns the right this displaces, if `server` still held one for a live caller. The
    /// caller of this function must fail that stranded caller: it can no longer be answered.
    pub fn grant(&mut self, server: usize, client: usize, ep_id: u32) -> Option<ReplyRight> {
        let client_epoch = self.epoch(client)?;
        let slot = self.held.get_mut(server)?;
        let displaced = slot.replace(ReplyRight {
            client,
            client_epoch,
            ep_id,
        });
        displaced.filter(|prev| self.is_current(*prev))
    }

    /// Consume `server`'s reply right and return the caller to wake.
    ///
    /// `waiting_on(client)` reports the endpoint `client` is currently blocked on waiting for
    /// a reply, or `None` if it is not waiting for one. The reply is delivered only if the
    /// caller is the same incarnation and is still waiting on the endpoint the call used.
    /// The right is consumed either way.
    pub fn redeem(
        &mut self,
        server: usize,
        waiting_on: impl FnOnce(usize) -> Option<u32>,
    ) -> Option<usize> {
        let right = self.held.get_mut(server)?.take()?;
        if !self.is_current(right) {
            return None;
        }
        (waiting_on(right.client) == Some(right.ep_id)).then_some(right.client)
    }

    /// Drop every right that names `client`. Call this whenever `client` stops waiting for a
    /// reply for any reason other than receiving it.
    pub fn forget_client(&mut self, client: usize) {
        for slot in &mut self.held {
            if slot.is_some_and(|right| right.client == client) {
                *slot = None;
            }
        }
    }

    /// Retire the domain in `slot`: start a new incarnation, drop every right naming the old
    /// one as a caller, and return the right it still held as a server (if its caller is
    /// live) so that caller can be failed.
    pub fn retire(&mut self, slot: usize) -> Option<ReplyRight> {
        let epoch = self.epoch.get_mut(slot)?;
        *epoch = epoch.wrapping_add(1);
        self.forget_client(slot);
        let owed = self.held.get_mut(slot)?.take()?;
        self.is_current(owed).then_some(owed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SERVER: usize = 2;
    const OTHER_SERVER: usize = 4;
    const CLIENT: usize = 3;
    const EP_S: u32 = 5;
    const EP_T: u32 = 6;

    fn waiting(client: usize, ep: u32) -> impl FnOnce(usize) -> Option<u32> {
        move |asked| (asked == client).then_some(ep)
    }

    #[test]
    fn reply_reaches_the_caller_that_is_still_waiting_on_the_same_endpoint() {
        let mut t = ReplyTable::<8>::new();
        assert_eq!(t.grant(SERVER, CLIENT, EP_S), None);
        assert_eq!(t.redeem(SERVER, waiting(CLIENT, EP_S)), Some(CLIENT));
        // Single use: a second reply finds nothing.
        assert_eq!(t.redeem(SERVER, waiting(CLIENT, EP_S)), None);
    }

    #[test]
    fn withheld_reply_cannot_reach_a_new_domain_in_the_same_slot() {
        let mut t = ReplyTable::<8>::new();
        t.grant(SERVER, CLIENT, EP_S);
        // The caller is destroyed and a new domain is spawned into its slot...
        assert_eq!(t.retire(CLIENT), None);
        // ...which calls a different server and blocks waiting for that reply.
        assert_eq!(t.grant(OTHER_SERVER, CLIENT, EP_T), None);
        // The first server's withheld reply must not be delivered to it.
        assert_eq!(t.redeem(SERVER, waiting(CLIENT, EP_T)), None);
        assert_eq!(t.redeem(SERVER, waiting(CLIENT, EP_S)), None);
        // The legitimate server can still answer.
        assert_eq!(t.redeem(OTHER_SERVER, waiting(CLIENT, EP_T)), Some(CLIENT));
    }

    #[test]
    fn stale_right_from_an_older_incarnation_is_rejected_even_if_not_forgotten() {
        let mut t = ReplyTable::<8>::new();
        t.grant(SERVER, CLIENT, EP_S);
        let stale = t.held_by(SERVER).expect("right");
        t.retire(CLIENT);
        assert!(!t.is_current(stale));
        // Re-install the stale right by hand: the epoch check alone must reject it.
        t.held[SERVER] = Some(stale);
        assert_eq!(t.redeem(SERVER, waiting(CLIENT, EP_S)), None);
    }

    #[test]
    fn reply_is_not_delivered_to_the_same_callers_next_call_on_another_endpoint() {
        let mut t = ReplyTable::<8>::new();
        t.grant(SERVER, CLIENT, EP_S);
        // Same incarnation, but the caller is now blocked on a call through another endpoint.
        assert_eq!(t.redeem(SERVER, waiting(CLIENT, EP_T)), None);
        // And not delivered to a caller that is no longer waiting at all.
        t.grant(SERVER, CLIENT, EP_S);
        assert_eq!(t.redeem(SERVER, |_| None), None);
    }

    #[test]
    fn forgetting_a_caller_drops_every_right_that_names_it() {
        let mut t = ReplyTable::<8>::new();
        t.grant(SERVER, CLIENT, EP_S);
        t.grant(OTHER_SERVER, 1, EP_T);
        t.forget_client(CLIENT);
        assert_eq!(t.held_by(SERVER), None);
        assert_eq!(t.redeem(SERVER, waiting(CLIENT, EP_S)), None);
        // Rights for other callers are untouched.
        assert_eq!(t.redeem(OTHER_SERVER, waiting(1, EP_T)), Some(1));
    }

    #[test]
    fn granting_over_an_unanswered_right_reports_the_stranded_caller() {
        let mut t = ReplyTable::<8>::new();
        t.grant(SERVER, CLIENT, EP_S);
        let displaced = t.grant(SERVER, 1, EP_S).expect("displaced");
        assert_eq!(displaced.client, CLIENT);
        assert_eq!(displaced.ep_id, EP_S);
        // A displaced right whose caller is already gone is not reported.
        t.retire(1);
        assert_eq!(t.grant(SERVER, CLIENT, EP_S), None);
    }

    #[test]
    fn retiring_a_server_returns_the_caller_it_still_owed() {
        let mut t = ReplyTable::<8>::new();
        t.grant(SERVER, CLIENT, EP_S);
        let owed = t.retire(SERVER).expect("owed");
        assert_eq!(owed.client, CLIENT);
        assert_eq!(t.held_by(SERVER), None);
        assert_eq!(t.epoch(SERVER), Some(1));
        // Nothing owed the second time, and nothing owed to a caller that is itself gone.
        assert_eq!(t.retire(SERVER), None);
        t.grant(SERVER, CLIENT, EP_S);
        t.retire(CLIENT);
        assert_eq!(t.retire(SERVER), None);
    }

    #[test]
    fn out_of_range_slots_are_ignored() {
        let mut t = ReplyTable::<4>::new();
        assert_eq!(t.epoch(4), None);
        assert_eq!(t.grant(4, 1, EP_S), None);
        assert_eq!(t.grant(1, 4, EP_S), None);
        assert_eq!(t.held_by(1), None);
        assert_eq!(t.redeem(4, |_| Some(EP_S)), None);
        assert_eq!(t.retire(4), None);
        t.forget_client(4);
        assert_eq!(t, ReplyTable::<4>::new());
    }
}
