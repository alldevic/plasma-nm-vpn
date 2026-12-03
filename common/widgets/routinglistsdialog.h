// SPDX-License-Identifier: MIT
#pragma once

#include <QDialog>

#include "routinglists.h"

class QComboBox;
class QDialogButtonBox;
class QLabel;
class QLineEdit;
class QListWidget;
class QPlainTextEdit;

// The user's named lists (9.15): a name, direct or through the VPN, domains and subnets one a line, checked by the
// 2.2 validators. Saving writes the user's file and offers to update the profiles that use a changed list.
class PNV_WIDGETS_EXPORT PnvRoutingListsDialog : public QDialog
{
    Q_OBJECT
public:
    explicit PnvRoutingListsDialog(QWidget *parent = nullptr);
    ~PnvRoutingListsDialog() override;

    // The messages for a list that the validators or the name rules reject; empty when it is valid. For tests.
    static QStringList problems(const PnvRoutingList &list, const QList<PnvRoutingList> &all);
    // For tests: the question before profiles are updated; by default a message box.
    void setUpdateConfirmation(std::function<bool(const QStringList &profiles)> confirm);

    void accept() override;

private:
    void select(int row);
    void store();
    void refresh();

    QList<PnvRoutingList> m_lists, m_saved;
    int m_current = -1;
    bool m_unreadable = false;
    QListWidget *m_names;
    QLineEdit *m_name;
    QComboBox *m_purpose;
    QPlainTextEdit *m_domains, *m_subnets;
    QLabel *m_problems;
    QDialogButtonBox *m_buttons;
    std::function<bool(const QStringList &)> m_confirm;
};
