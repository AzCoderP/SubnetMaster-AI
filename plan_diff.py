"""Deterministic comparison of saved design revisions."""
FIELDS = ('network_id', 'prefix', 'gateway', 'subnet_mask', 'required')


def compare_plans(before, after):
    old = {row['department']: row for row in before.get('results', [])}
    new = {row['department']: row for row in after.get('results', [])}
    changes = []
    for name in sorted(old.keys() | new.keys()):
        if name not in old:
            changes.append({'department': name, 'status': 'added', 'fields': {}})
        elif name not in new:
            changes.append({'department': name, 'status': 'removed', 'fields': {}})
        else:
            fields = {field: {'before': old[name].get(field), 'after': new[name].get(field)}
                      for field in FIELDS if old[name].get(field) != new[name].get(field)}
            if fields:
                changes.append({'department': name, 'status': 'changed', 'fields': fields})
    return {'changes': changes, 'count': len(changes), 'base_changed': before.get('base_network') != after.get('base_network'),
            'rollback': 'Restore the previous saved revision and review its device configurations before deployment.'}
