// SPDX-License-Identifier: MIT
// pnv-kcm-form STEPS: the installed subscriptions module, loaded as System Settings loads it, offscreen. STEPS is a
// JSON array of steps, each printing nothing but "state", which prints the module's state as a JSON line:
//   ["add", url]               the address typed and Add pressed
//   ["wait", seconds]          the event loop runs (the updater's Changed signals arrive)
//   ["check", [remark, ...]]   exactly these servers checked, then Apply
//   ["defaults", {...}]        mode by its data, kill-switch, dns; then Apply
//   ["set", name, on]          a check box, not applied
//   ["click", name]            a button
//   ["apply"]
//   ["import", body]           a saved response pasted
//   ["remove", withConnections]
//   ["auto"]                   "Choose the server automatically" turned on
//   ["start", name]            the VPN that connects by itself, by its text
//   ["network", name, on]      a network ticked or not
//   ["line", name, text]       a text field, and Enter there
//   ["state"]
// With PNV_KCM_OLDER_UPDATER=1 the driver owns the updater's name itself first, as an updater of 0.3.0 still running
// after an upgrade: no Version (10.1).
#include <KCModule>
#include <KPluginFactory>
#include <KPluginMetaData>
#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QDBusConnection>
#include <QElapsedTimer>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QKeyEvent>
#include <QLineEdit>
#include <QPushButton>
#include <QTreeWidget>

#include <cstdio>

class OlderUpdater : public QObject
{
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "io.github.alldevic.PlasmaNmVpn.Subscriptions")
public Q_SLOTS:
    Q_SCRIPTABLE QString List()
    {
        return QStringLiteral("[]");
    }
};

static void run(int ms)
{
    QElapsedTimer t;
    t.start();
    while (t.elapsed() < ms)
        QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
}

int main(int argc, char **argv)
{
    QApplication app(argc, argv);
    if (argc != 2) {
        fprintf(stderr, "usage: pnv-kcm-form STEPS\n");
        return 2;
    }
    OlderUpdater older;
    if (qEnvironmentVariableIntValue("PNV_KCM_OLDER_UPDATER")) {
        QDBusConnection bus = QDBusConnection::sessionBus();
        if (!bus.registerService(QStringLiteral("io.github.alldevic.PlasmaNmVpn"))
            || !bus.registerObject(QStringLiteral("/Subscriptions"), &older, QDBusConnection::ExportScriptableSlots)) {
            fprintf(stderr, "cannot own the updater's name\n");
            return 1;
        }
    }
    const KPluginMetaData md = KPluginMetaData::findPluginById(QStringLiteral("plasma/kcms/systemsettings_qwidgets"),
                                                               QStringLiteral("kcm_pnv_subscriptions"));
    auto result = KPluginFactory::instantiatePlugin<KCModule>(md);
    if (!result) {
        fprintf(stderr, "cannot load the module: %s\n", qPrintable(result.errorText));
        return 1;
    }
    KCModule *kcm = result.plugin;
    QWidget *w = kcm->widget();
    w->show();
    kcm->load();
    const auto child = [w](auto *type, const char *name) {
        auto *c = w->findChild<std::remove_pointer_t<decltype(type)> *>(QLatin1String(name));
        if (!c) {
            fprintf(stderr, "no %s\n", name);
            exit(1);
        }
        return c;
    };
    for (const QJsonValue &v : QJsonDocument::fromJson(argv[1]).array()) {
        const QJsonArray step = v.toArray();
        const QString what = step[0].toString();
        if (what == QLatin1String("add")) {
            child((QLineEdit *)nullptr, "url")->setText(step[1].toString());
            child((QPushButton *)nullptr, "add")->click();
        } else if (what == QLatin1String("wait")) {
            run(int(step[1].toDouble() * 1000));
        } else if (what == QLatin1String("check")) {
            QStringList remarks;
            for (const QJsonValue &r : step[1].toArray())
                remarks << r.toString();
            QTreeWidget *servers = child((QTreeWidget *)nullptr, "servers");
            for (int i = 0; i < servers->topLevelItemCount(); i++) {
                QTreeWidgetItem *row = servers->topLevelItem(i);
                if (row->flags() & Qt::ItemIsUserCheckable)
                    row->setCheckState(0, remarks.contains(row->text(0)) ? Qt::Checked : Qt::Unchecked);
            }
            kcm->save();
        } else if (what == QLatin1String("defaults")) {
            const QJsonObject d = step[1].toObject();
            QComboBox *routing = child((QComboBox *)nullptr, "routing");
            routing->setCurrentIndex(routing->findData(d.value(QStringLiteral("routing")).toString()));
            child((QCheckBox *)nullptr, "killSwitch")->setChecked(d.value(QStringLiteral("kill-switch")).toBool());
            child((QCheckBox *)nullptr, "lanDiscovery")->setChecked(d.value(QStringLiteral("lan-discovery")).toBool());
            child((QCheckBox *)nullptr, "privateDirect")->setChecked(d.value(QStringLiteral("private-direct")).toBool());
            child((QCheckBox *)nullptr, "proxiedUdp")->setChecked(d.value(QStringLiteral("proxied-udp")).toBool());
            child((QLineEdit *)nullptr, "dns")->setText(d.value(QStringLiteral("dns")).toString());
            kcm->save();
        } else if (what == QLatin1String("set")) {
            child((QCheckBox *)nullptr, qPrintable(step[1].toString()))->setChecked(step[2].toBool());
        } else if (what == QLatin1String("click")) {
            child((QPushButton *)nullptr, qPrintable(step[1].toString()))->click();
        } else if (what == QLatin1String("apply")) {
            kcm->save();
        } else if (what == QLatin1String("import")) {
            QMetaObject::invokeMethod(kcm, "importResponse", Q_ARG(QString, step[1].toString()));
        } else if (what == QLatin1String("auto")) {
            child((QCheckBox *)nullptr, "auto")->setChecked(true);
        } else if (what == QLatin1String("start")) {
            QComboBox *start = child((QComboBox *)nullptr, "start");
            start->setCurrentIndex(start->findText(step[1].toString()));
        } else if (what == QLatin1String("network")) {
            for (QTreeWidgetItem *row : child((QTreeWidget *)nullptr, "networks")->findItems(step[1].toString(), Qt::MatchExactly))
                row->setCheckState(0, step[2].toBool() ? Qt::Checked : Qt::Unchecked);
        } else if (what == QLatin1String("line")) {
            QLineEdit *line = child((QLineEdit *)nullptr, qPrintable(step[1].toString()));
            line->setText(step[2].toString());
            QKeyEvent enter(QEvent::KeyPress, Qt::Key_Return, Qt::NoModifier);
            QCoreApplication::sendEvent(line, &enter);
        } else if (what == QLatin1String("remove")) {
            QMetaObject::invokeMethod(kcm, "removeSubscription", Q_ARG(bool, step[1].toBool()));
        } else if (what == QLatin1String("state")) {
            QString state;
            QMetaObject::invokeMethod(kcm, "state", Q_RETURN_ARG(QString, state));
            printf("%s\n", qPrintable(state));
            fflush(stdout);
        } else {
            fprintf(stderr, "unknown step %s\n", qPrintable(what));
            return 2;
        }
    }
    delete kcm;
    return 0;
}

#include "kcm-form.moc"
