// SPDX-License-Identifier: MIT
// What a fetch that did not give servers means for the user (9.18), as one sentence for the module and the
// notification; empty when the fetch worked.
#pragma once

#include <QString>

#include "fetchclient.h"

struct PnvSubscriptionState;

// first: the subscription's first fetch, when a blocked panel calls for a VPN first or a saved response.
QString pnvExplainFetch(const PnvFetchAnswer &answer, const PnvSubscriptionState &subscription, bool first);
// An https:// URL a subscription may have; refusal reason otherwise, empty when it may.
QString pnvRefuseUrl(const QString &url);
// A known degraded-state line of a banner, translated; other lines as they are (9.4).
QString pnvBannerText(const QString &line);
