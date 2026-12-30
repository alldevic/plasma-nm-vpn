// SPDX-License-Identifier: MIT
#pragma once

#include "block.h"
#include "routinglists.h"

class QCheckBox;
class QComboBox;
class QLabel;
class QListWidget;
class QPushButton;

// "Routing" (9.15): the mode, named by outcome, with what the ISP sees; the state of the mode's list; the user's
// named lists to use, expanded into the profile at save. Entries the profile holds that the user's lists do not
// explain (a subscription's, set by hand, or of a list this user does not have) stay as they are.
class PNV_WIDGETS_EXPORT PnvRoutingBlock : public PnvBlock
{
    Q_OBJECT
public:
    explicit PnvRoutingBlock(const QString &service, QWidget *parent = nullptr);
    ~PnvRoutingBlock() override;

    void load(const NMStringMap &data) override;
    void write(NMStringMap &data) const override;

    // The list state shown for a mode, from the store's manifest and the package's lists.conf; public for tests.
    static QString listState(const QString &mode, const QString &manifest, const QString &conf, qint64 now);

protected:
    QList<Field> fields() const override;

private:
    void editLists();
    void fillLists(const QStringList &checked);
    QStringList checkedNames() const;
    bool forcedChecked() const;
    void updateMode();

    bool m_awg;
    QComboBox *m_mode;
    QLabel *m_modeHint, *m_listState, *m_own;
    QListWidget *m_lists;
    QCheckBox *m_proxiedUdp, *m_runApps;
    QWidget *m_udpRow;
    QPushButton *m_edit;
    QList<PnvRoutingList> m_user;
    QStringList m_unknown;
    NMStringMap m_residual;
};
