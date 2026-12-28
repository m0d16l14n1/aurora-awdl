// SPDX-License-Identifier: GPL-2.0-only
#include "rowmodel.h"

#include <QJsonObject>

RowModel::RowModel(QList<QByteArray> roles, QObject *parent) : QAbstractListModel(parent), m_roles(std::move(roles))
{
    m_roles.prepend("key");
}

QVariant RowModel::data(const QModelIndex &index, int role) const
{
    const int column = role - Qt::UserRole;
    if (!checkIndex(index, CheckIndexOption::IndexIsValid) || column < 0 || column >= m_roles.size())
        return {};
    return m_rows[index.row()][column];
}

QHash<int, QByteArray> RowModel::roleNames() const
{
    QHash<int, QByteArray> names;
    for (int i = 0; i < m_roles.size(); ++i)
        names.insert(Qt::UserRole + i, m_roles[i]);
    return names;
}

void RowModel::set(const QJsonArray &rows)
{
    const auto before = m_rows.size();
    for (int i = 0; i < rows.size(); ++i) {
        const QJsonObject object = rows[i].toObject();
        Row row;
        row.reserve(m_roles.size());
        for (const QByteArray &role : std::as_const(m_roles))
            row.append(object.value(QLatin1StringView(role)).toVariant());

        qsizetype at = i;
        while (at < m_rows.size() && m_rows[at][0] != row[0])
            ++at;
        if (at == m_rows.size()) {
            beginInsertRows({}, i, i);
            m_rows.insert(i, std::move(row));
            endInsertRows();
            continue;
        }
        if (at != i) {
            beginMoveRows({}, int(at), int(at), {}, i);
            m_rows.move(at, i);
            endMoveRows();
        }
        QList<int> changed;
        for (int c = 0; c < row.size(); ++c) {
            if (m_rows[i][c] != row[c])
                changed.append(Qt::UserRole + c);
        }
        if (!changed.isEmpty()) {
            m_rows[i] = std::move(row);
            Q_EMIT dataChanged(index(i), index(i), changed);
        }
    }
    if (m_rows.size() > rows.size()) {
        beginRemoveRows({}, int(rows.size()), int(m_rows.size()) - 1);
        m_rows.resize(rows.size());
        endRemoveRows();
    }
    if (m_rows.size() != before)
        Q_EMIT countChanged();
}
