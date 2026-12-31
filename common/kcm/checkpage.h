// SPDX-License-Identifier: MIT
// System Settings → VPN → Check (0.9.0): whether the connection of ours that is up works and how, which way an address goes,
// and the address others see. Everything is asked as the user, nothing is changed.
#pragma once

#include <NetworkManagerQt/VpnConnection>
#include <QJsonObject>
#include <QWidget>

#include <functional>

class PnvKillSwitchBanner;
class QLabel;
class QLineEdit;
class QListWidget;
class QPushButton;

class PnvCheckPage : public QWidget
{
    Q_OBJECT
public:
    explicit PnvCheckPage(QWidget *parent = nullptr);
    void run();
    void which();
    void external();
    // Every line without names, addresses and secrets, in English: for an issue.
    QString report() const;
    // For the offscreen driver.
    QJsonObject state() const;

protected:
    bool eventFilter(QObject *watched, QEvent *event) override;

private:
    enum Result { Good, Note, Bad };
    // line: its place, taken with this call and filled in later.
    int add(Result result, const QString &text, const QString &report);
    void set(int line, Result result, const QString &text, const QString &report);
    void connection(const NetworkManager::VpnConnection::Ptr &vpn);
    void tunnel(const NetworkManager::VpnConnection::Ptr &vpn, const QString &server);
    void names();
    // nmvpn --check's answer for a host; empty with the reason when there is none.
    void ask(const QString &host, const std::function<void(const QJsonObject &, const QString &)> &done);

    PnvKillSwitchBanner *m_block;
    QListWidget *m_lines;
    QLineEdit *m_typed;
    QLabel *m_way, *m_external;
    QPushButton *m_copy;
    QStringList m_report;
    int m_round = 0, m_asked = 0; // answers of an earlier check are dropped
};
