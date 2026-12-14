(function () {
  'use strict';

  const SWAPS_SHOWN = 50;

  const postJson = async (url, body) => {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' },
      body: JSON.stringify(body)
    });
    const data = await res.json();
    if (!Array.isArray(data)) {
      throw new Error(data.error || 'Unexpected response');
    }
    return data;
  };

  const fetchBids = (url, address) => postJson(url, {
    counterparty: address,
    sort_by: 'created_at',
    sort_dir: 'desc',
    with_expired: true,
    limit: SWAPS_SHOWN
  });

  const message = (text) =>
    `<tr class="text-gray-500 dark:text-gray-100"><td class="py-3 px-6" colspan="6">${text}</td></tr>`;

  const loadSwaps = async () => {
    const body = document.getElementById('identity-swaps');
    if (!body) return;
    const address = body.dataset.address;
    try {
      const [sent, received] = await Promise.all([
        fetchBids('/json/sentbids', address),
        fetchBids('/json/bids', address)
      ]);
      const swaps = sent.map((bid) => ({ bid, isSent: true }))
        .concat(received.map((bid) => ({ bid, isSent: false })))
        .sort((a, b) => b.bid.created_at - a.bid.created_at)
        .slice(0, SWAPS_SHOWN);
      body.innerHTML = swaps.length
        ? swaps.map(({ bid, isSent }) => PlanRows.createBidRow(bid, { isSent, showSource: true })).join('')
        : message('No swaps with this address.');
    } catch (e) {
      console.error('Error loading swaps:', e);
      body.innerHTML = message('Could not load swaps.');
    }
  };

  const loadOffers = async () => {
    const body = document.getElementById('identity-offers');
    if (!body) return;
    try {
      const offers = await postJson('/json/offers', { addr_from: body.dataset.address });
      body.innerHTML = offers.length
        ? offers.map(PlanRows.createOfferRow).join('')
        : message('No live offers from this address.');
    } catch (e) {
      console.error('Error loading offers:', e);
      body.innerHTML = message('Could not load offers.');
    }
  };

  document.addEventListener('DOMContentLoaded', () => {
    loadOffers();
    loadSwaps();
  });
})();
