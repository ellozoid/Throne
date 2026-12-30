#pragma once
#include "include/ui/setting/route/AppRoutes.h"
#include "include/api/RPC.h"
#include "include/configs/HopPath.h"
#include "include/database/RoutesRepo.h"
#include "include/database/SettingsRepo.h"
#include "include/engine/EditLocks.h"
#include "include/engine/EngineHost.h"
#include "include/engine/connection/ConnectionManager.h"
#include "include/engine/services/RouteService.h"
#include "include/engine/services/StatsService.h"
#include "include/engine/tests/TestRunner.h"
#include "include/global/RunningProfiles.hpp"
#include "include/global/Utils.hpp"
#include <QCryptographicHash>
#include <QDateTime>
#include <QPainter>
#include <QPointer>
#include <QSettings>
#include <QTimer>
#include <QToolButton>
#include <QDir>

namespace AppRoutes {
inline QString pathKey(QString input) {
    input = QDir::fromNativeSeparators(input);
#ifdef Q_OS_WIN
    return input.toCaseFolded();
#else
    return input;
#endif
}

inline bool matches(Field f, const QString &value, const Stats::ConnectionMetadata &c) {
    if (f == &Rule::process_path) return pathKey(c.processPath) == pathKey(value);
    if (f == &Rule::process_name) return pathKey(c.process) == pathKey(value);
    if (f == &Rule::ip_cidr) {
        QHostAddress ip(Stats::EndpointHost(c.dest));
        return !ip.isNull() && ip.isInSubnet(QHostAddress::parseSubnet(value));
    }
    QString host = c.domain.isEmpty() ? Stats::EndpointHost(c.dest) : c.domain;
    if (host.endsWith('.')) host.chop(1);
    QString suffix = value;
    if (suffix.startsWith('.')) suffix.remove(0,1);
    return host.compare(suffix,Qt::CaseInsensitive) == 0 ||
        (f == &Rule::domain_suffix && host.endsWith("." + suffix,Qt::CaseInsensitive));
}

inline QString rate(qint64 bytes) {
    if (bytes >= 1048576) return QString::number(bytes/1048576., 'f', 1) + " МБ/с";
    if (bytes >= 1024) return QString::number(bytes/1024., 'f', 1) + " КБ/с";
    return QString::number(bytes) + " Б/с";
}

class RouteSwitch final : public QAbstractButton {
public:
    explicit RouteSwitch(QWidget* parent) : QAbstractButton(parent) {
        setCheckable(true);
        setFixedSize(50,32);
        setCursor(Qt::PointingHandCursor);
        setFocusPolicy(Qt::StrongFocus);
    }
    void paintEvent(QPaintEvent*) override {
        QPainter p(this);
        p.setRenderHint(QPainter::Antialiasing);
        p.setPen(Qt::NoPen);
        p.setBrush(isChecked() ? QColor("#098868") : QColor("#818a98"));
        p.drawRoundedRect(QRectF(5,6,40,20),10,10);
        p.setBrush(Qt::white);
        p.drawEllipse(QPointF(isChecked()?35:15,16),7,7);
        if (hasFocus()) {
            p.setBrush(Qt::NoBrush);
            p.setPen(palette().highlight().color());
            p.drawRoundedRect(QRectF(2,3,46,26),12,12);
        }
    }
};

class LivePage final : public QWidget {
    using Profile = Configs::RouteProfile;
    bool apps;
    bool editing = false;
    bool listing = false;
    bool processesKnown = false;
    QSet<QString> processes;
    qint64 scanDue = 0;
    qint64 probeDue = 0;
    quint64 revision = 0;
    std::shared_ptr<Profile> current;
    QTreeWidget* table = new QTreeWidget;
    QLabel* summary = new QLabel;
    QLineEdit* search = new QLineEdit;
    QCheckBox* automatic = new QCheckBox("Автотест");
    QPushButton* addButton;
    QPushButton* server = new QPushButton("Сервер…");
    QPushButton* remove = new QPushButton("Удалить");
    QPushButton* ping = new QPushButton("Пинг");
    QPushButton* exitIp = new QPushButton("IP");
    QSettings saved{QDir::current().filePath("app-routing.ini"),QSettings::IniFormat};
    QFileIconProvider icons;

    static auto repo() { return Configs::dataManager->routesRepo.get(); }
    static auto get(int id) { return Configs::dataManager->profilesRepo->GetProfile(id); }
    static auto connection() { return Engine::host()->connection(); }
    static auto tests() { return Engine::host()->tests(); }

    QString key(const Rule& r) const {
        auto f = simple(r);
        const auto key = QString::number(current->id) + "/" + (f == &Rule::process_path ? "path/" : "name/") + pathKey((r.*f).first());
        return "apps/" + QString::fromLatin1(QCryptographicHash::hash(key.toUtf8(), QCryptographicHash::Sha256).toHex());
    }

    int selected() const {
        const auto row = table->currentItem();
        return row && !row->isHidden() ? row->data(0,Qt::UserRole).toInt() : -1;
    }

    static bool on(const Rule& r) {
        return !r.disabled && (r.outboundID >= 0 || r.outboundID == Configs::proxyID || r.outboundID == Configs::warpBypassID);
    }

    int serverId(const Rule& rule) const {
        if (rule.outboundID == Configs::proxyID) {
            auto active = connection()->runningSnapshot();
            if (active) return active->id;
        }
        return rule.outboundID;
    }

    void refreshButtons() {
        const int index = selected();
        const bool ready = index >= 0 && current && !current->isRaw;
        server->setEnabled(ready);
        remove->setEnabled(ready);
        bool canTest = ready && serverId(*current->Rules.at(index)) >= 0 && !tests()->isRunning();
        ping->setEnabled(canTest);
        exitIp->setEnabled(canTest);
    }

    void filter() {
        for (int i=0; i<table->topLevelItemCount(); ++i) {
            auto row = table->topLevelItem(i);
            row->setHidden(!(row->toolTip(1)+" "+row->text(1)+" "+row->text(2)).contains(search->text().trimmed(),Qt::CaseInsensitive));
        }
        refreshButtons();
    }

    void reload() {
        const int index = selected();
        table->clear();
        revision = repo()->Revision();
        const auto source = repo()->GetRouteProfile(Configs::ActiveRouteId());
        current = source ? std::make_shared<Profile>(*source) : nullptr;
        addButton->setEnabled(current && !current->isRaw);
        if (!current || current->isRaw) {
            summary->setText("Выберите обычный профиль правил в Routing");
            refreshButtons();
            return;
        }
        for (int i=0; i<current->Rules.size(); ++i) {
            const auto& r = *current->Rules.at(i);
            const auto f = simple(r);
            if (!f || apps != (f == &Rule::process_name || f == &Rule::process_path)) continue;
            const auto target = (r.*f).first();
            auto row = new QTreeWidgetItem(table);
            row->setData(0,Qt::UserRole,i);
            row->setSizeHint(0,QSize(54,46));
            auto toggle = new RouteSwitch(table);
            toggle->setChecked(apps ? on(r) : !r.disabled);
            toggle->setAccessibleName((apps ? "VPN " : "Правило ") + target);
            toggle->setToolTip(apps ? "Выкл. → напрямую. Вкл. → выбранный сервер." : "Выключенное правило адреса пропускается");
            table->setItemWidget(row,0,toggle);
            connect(toggle,&QAbstractButton::clicked,this,[this,i](bool enabled){ change(i,enabled?1:0); });
            auto title = f == &Rule::process_path ? QFileInfo(target).fileName() : target;
            row->setText(1,title);
            if (f == &Rule::process_path && !pathKey(target).startsWith("//") && QFileInfo(target).isAbsolute())
                row->setIcon(1,icons.icon(QFileInfo(target)));
            row->setToolTip(1,target + "\n" + kind(f) + " · приоритет " + QString::number(i+1));
            if (i == index) table->setCurrentItem(row);
        }
        if (!table->currentItem() && table->topLevelItemCount()) table->setCurrentItem(table->topLevelItem(0));
        filter();
    }

    void change(int index, int action) {
        if (editing || !current) return;
        editing = true;
        edit(index,action);
        editing = false;
        reload();
        poll();
    }

    void edit(int index, int action) {
        auto warn = [this](const QString& msg){ QMessageBox::warning(this,"Маршрутизация",msg); };
        auto valid = [this] {
            return current && !current->isRaw && Configs::ActiveRouteId()==current->id &&
                revision==repo()->Revision() && !Engine::IsBeingEdited(Engine::EditTarget::Routes,current->id);
        };
        if (!valid()) return warn("Профиль изменился или открыт в другом редакторе. Повторите действие.");
        auto next = std::make_shared<Profile>(*current);
        auto rule = next->Rules.value(index);
        QString remember;
        int previous = -100;
        if (action == 3) {
            bool added = false;
            Page picker(next,[&added]{ added = true; });
            picker.setParent(this);
            if (apps) picker.addPrograms(); else picker.addAddress();
            if (!added) return;
        } else if (!rule || !simple(*rule)) return;
        else if (action == 4) {
            if (QMessageBox::question(this,"Удалить правило?",rule->name)!=QMessageBox::Yes) return;
            next->Rules.removeAt(index);
        } else if (!apps && action <= 1) rule->disabled = !action;
        else if (apps && !action) {
            remember = key(*rule);
            previous = rule->outboundID;
            rule->outboundID = Configs::directID;
            rule->disabled = false;
        } else {
            int id = rule->outboundID;
            if (action == 1 && !rule->disabled && id == Configs::directID) {
                id = saved.value(key(*rule),-100).toInt();
                if (id>=0 && !get(id)) id = -100;
            }
            if (action == 2 || (id<0 && id!=Configs::proxyID && id!=Configs::warpBypassID)) {
                auto choice = choose(this,id);
                if (!choice) return;
                id = *choice;
            }
            if (apps && id == Configs::directID && on(*rule)) {
                remember=key(*rule);
                previous=rule->outboundID;
            }
            rule->outboundID = id;
            rule->disabled = false;
        }
        if (!valid()) return warn("Правила изменились. Откройте назначение ещё раз.");
        if (connection()->connectionState()==Engine::ConnectionState::Connecting ||
            connection()->connectionState()==Engine::ConnectionState::Stopping)
            return warn("Дождитесь завершения переключения подключения.");
        for (const auto& entry : next->Rules) {
            if (entry->disabled || entry->outboundID < 0 || !simple(*entry)) continue;
            auto profile = get(entry->outboundID);
            if (!profile) return warn("Сервер удалён. Выберите другой.");
            auto issue = Configs::RouteOutboundProblem(profile, [](int id) { return get(id); });
            if (!issue.text.isEmpty()) return warn(issue.text);
        }
        if (auto error=Engine::RouteService::Save(next)) return warn(error->message);
        if (!remember.isEmpty()) saved.setValue(remember,previous);
        if (apps && action==4) saved.remove(key(*rule));
        saved.sync();
        if (connection()->restartPending() && connection()->connectionState()==Engine::ConnectionState::Running)
            connection()->applyPendingRestart();
    }

    void scanProcesses() {
        if (listing) return;
        listing = true;
        QPointer<LivePage> guard(this);
        runOnNewThread([guard] {
            QSet<QString> found;
            bool ok = false;
            if (API::defaultClient && API::defaultClient->IsConnected()) {
                const auto reply = API::defaultClient->ListProcesses(&ok);
                ok = ok && reply.error.value_or("").empty();
                for (const auto& p : reply.processes) {
                    found.insert(pathKey(QString::fromStdString(p.name.value_or(""))));
                    found.insert(pathKey(QString::fromStdString(p.path.value_or(""))));
                }
            }
            runOnUiThread([guard,found,ok] {
                if (guard) {
                    guard->listing = false;
                    guard->processesKnown = ok;
                    guard->processes = found;
                }
            });
        });
    }

    void poll() {
        if (editing || !isVisible() || !Engine::host() || Configs::dataManager->settingsRepo->prepare_exit) return;
        if (!current || current->id!=Configs::ActiveRouteId() || revision!=repo()->Revision()) reload();
        if (!current || current->isRaw) return;
        auto stats = Engine::host()->stats();
        const auto now = QDateTime::currentMSecsSinceEpoch();
        const bool running = connection()->connectionState()==Engine::ConnectionState::Running;
        const bool tun = running && connection()->runningTun();
        const bool ready = running && Configs::RunningRouteId()==current->id && !connection()->restartPending();
        if (running) stats->watchConnections();
        const auto snapshot = stats->connectionSnapshot();
        const bool fresh = ready && Configs::dataManager->settingsRepo->enable_stats &&
            snapshot.updatedAtMs>0 && qAbs(now-snapshot.updatedAtMs)<4500;
        const auto actual = Configs::GetRunningRouteRules();
        if (apps && now >= scanDue && table->topLevelItemCount()) {
            scanDue = now+5000;
            scanProcesses();
        }
        QString mode = !running ? "Остановлено" : !ready ? "Не применено" : apps && !tun ? "TUN выкл."
            : !fresh ? "Нет статистики" : tun ? "TUN вкл." : "Прокси";
        summary->setText(mode);
        summary->setToolTip("Профиль правил: " + current->name + "\nОстальной трафик: " + destination(current->defaultOutboundID));
        QList<int> ids;
        for (int i=0; i<table->topLevelItemCount(); ++i) {
            auto row=table->topLevelItem(i);
            const auto& rule=*current->Rules.at(row->data(0,Qt::UserRole).toInt());
            const auto f=simple(rule);
            const QString target=(rule.*f).first();
            const int id=serverId(rule);
            const auto node=id>=0 ? get(id) : nullptr;
            const int ms=node ? node->latency : 0;
            auto route=destination(rule.outboundID);
            if (apps && rule.outboundID==Configs::directID && saved.contains(key(rule)))
                route+="\n"+destination(saved.value(key(rule)).toInt());
            if (node) {
                QString code=country(route,node->test_country);
                if (code!="—") route=code+" · "+route;
                if (!rule.disabled && !ids.contains(id)) ids.append(id);
            }
            if (rule.disabled) route="Пропуск · "+route;
            if (route.startsWith("[") && route.contains("] ")) route=route.mid(route.indexOf("] ")+2);
            row->setText(2,route);
            row->setToolTip(2,route+"\nДважды нажмите для смены сервера");
            const auto ip=node && !node->ip_out.isEmpty() ? node->ip_out : QString("—");
            const QString latency=ms>0 ? QString::number(ms)+" мс" : ms<0 ? "Тест не прошёл" : "—";
            row->setText(4,latency+"\n"+ip);
            row->setToolTip(4,"Последний тест сервера, не замер приложения\n"+ip+
                (node && node->latency_at>0 ? "\nURL: "+QDateTime::fromSecsSinceEpoch(node->latency_at).toString("dd.MM hh:mm:ss") : ""));
            int hits=0, different=0, received=0;
            qint64 down=0,up=0,latest=0;
            QStringList routes;
            if (fresh) for (const auto& c : snapshot.rows) {
                if (!matches(f,target,c)) continue;
                if (c.closedAtMs) {
                    latest=qMax(latest,qint64(c.closedAtMs));
                    continue;
                }
                ++hits;
                if (c.download>0) ++received;
                down+=c.downloadSpeed;
                up+=c.uploadSpeed;
                if (!routes.contains(c.outboundName)) routes.append(c.outboundName);
                const bool same=rule.outboundID>=0 ? actual.routeProfileIds.value(c.outbound,-100)==id :
                    rule.outboundID==Configs::directID ? c.outbound=="direct" :
                    rule.outboundID==Configs::proxyID ? c.outbound=="proxy" : false;
                if (!same) ++different;
            }
            QString state=mode;
            int severity=0;
            if (fresh && hits) {
                state=different ? (different==hits ? "Другой маршрут" : "Разные маршруты") :
                    rule.outboundID==Configs::directID ? "Напрямую" : received ? "Есть ответ" : "Ждём ответ";
                severity=different ? -1 : received ? 1 : 0;
                state+=" · "+QString::number(hits);
            } else if (fresh && (!apps || tun)) {
                if (apps && processesKnown && !processes.contains(pathKey(target))) state="Не запущено";
                else if (latest && now-latest<60000) state="Закрыто "+QString::number(qMax<qint64>(0,(now-latest)/1000))+" с назад";
                else state="Нет соединений";
            }
            if (rule.disabled) {state="Правило выкл.";severity=0;}
            else if (id>=0 && !node) {state="Сервер удалён";severity=-1;}
            else if (apps && !tun && running) {state="TUN выкл.";severity=-1;}
            else if (node && ms<0 && !hits && running && node->latency_at && qAbs(now/1000-node->latency_at)<120) {
                state="Сбой теста";severity=-1;
            }
            row->setText(3,state);
            row->setToolTip(3,routes.isEmpty() ? state : "Выходы активных соединений:\n"+routes.join("\n"));
            if (severity) row->setForeground(3,QBrush(severity>0 ? QColor("#099769") : QColor("#da652e")));
            else row->setData(3,Qt::ForegroundRole,QVariant());
            row->setText(5,fresh ? "↓ "+rate(down)+"\n↑ "+rate(up) : "—");
        }
        if (automatic->isChecked() && ready && !ids.isEmpty() && now>=probeDue && !tests()->isRunning()) {
            probeDue=now+60000;
            tests()->runUrlTests(ids,{},false);
        }
        filter();
    }

public:
    explicit LivePage(bool programs, QWidget* parent) : QWidget(parent), apps(programs) {
        setObjectName(apps ? "liveApplications" : "liveAddresses");
        auto box=new QVBoxLayout(this);
        box->setContentsMargins(4,4,4,3);
        box->setSpacing(4);
        auto bar=new QHBoxLayout;
        addButton=new QPushButton(apps ? "+ Программа" : "+ Адрес");
        search->setPlaceholderText("Поиск");
        search->setClearButtonEnabled(true);
        search->setMinimumWidth(54);
        bar->addWidget(addButton);
        bar->addWidget(search,1);
        for (auto b : {server,remove,ping,exitIp}) bar->addWidget(b);
        automatic->setToolTip("Проверять назначенные серверы раз в минуту, пока открыта вкладка. Используется тестовый URL Throne.");
        bar->addWidget(automatic);
        summary->setTextFormat(Qt::PlainText);
        bar->addWidget(summary);
        box->addLayout(bar);
        table->setHeaderLabels({apps ? "VPN" : "Вкл.",apps ? "Приложение" : "Адрес","Назначение","Состояние","Тест / IP выхода","Скорость"});
        table->setRootIsDecorated(false);
        table->setAlternatingRowColors(true);
        table->setSelectionMode(QAbstractItemView::SingleSelection);
        table->setHorizontalScrollMode(QAbstractItemView::ScrollPerPixel);
        table->header()->setStretchLastSection(false);
        table->setColumnWidth(0,54);
        table->setColumnWidth(1,145);
        table->header()->setSectionResizeMode(2,QHeaderView::Stretch);
        table->setColumnWidth(3,146);
        table->setColumnWidth(4,131);
        table->setColumnWidth(5,103);
        table->header()->setMinimumSectionSize(52);
        box->addWidget(table,1);
        connect(search,&QLineEdit::textChanged,this,&LivePage::filter);
        connect(table,&QTreeWidget::currentItemChanged,this,&LivePage::refreshButtons);
        connect(table,&QTreeWidget::itemDoubleClicked,this,[this](QTreeWidgetItem* item,int col){
            if (col) change(item->data(0,Qt::UserRole).toInt(),2);
        });
        connect(addButton,&QPushButton::clicked,this,[this]{change(-1,3);});
        connect(server,&QPushButton::clicked,this,[this]{change(selected(),2);});
        connect(remove,&QPushButton::clicked,this,[this]{change(selected(),4);});
        for (auto b : {ping,exitIp}) connect(b,&QPushButton::clicked,this,[this,b]{
            if (selected()<0 || tests()->isRunning()) return;
            int id=serverId(*current->Rules.at(selected()));
            if (id<0 || !get(id)) return;
            if (b==ping) tests()->runUrlTests({id}); else tests()->runIpTests({id});
        });
        auto timer=new QTimer(this);
        connect(timer,&QTimer::timeout,this,&LivePage::poll);
        timer->start(1000);
    }
protected:
    void showEvent(QShowEvent* event) override {
        QWidget::showEvent(event);
        QTimer::singleShot(0,this,[this]{poll();});
    }
};
}
