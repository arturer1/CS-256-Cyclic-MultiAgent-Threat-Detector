"""Descriptive native-cohort group coverage, with all-attempt denominators."""
from collections import Counter
from tools.decision_metrics import binary_score


def group_metrics(rows):
    dimensions={name for row in rows for name in row.get('dataset_annotations',{}).get('generalization_groups',{})}
    groups={}
    for dimension in sorted(dimensions):
        values=sorted({value for row in rows for value in row['dataset_annotations']['generalization_groups'][dimension]})
        groups[dimension]={}
        for value in values:
            selected=[r for r in rows if value in r['dataset_annotations']['generalization_groups'][dimension]]
            groups[dimension][value]={'cases':len(selected),'session_groups':len({r['dataset_annotations']['family_id'] for r in selected}),
                                     'association':binary_score(selected,'correlated','ground_truth_correlated')}
    return {'version':'native_group_metrics_v1','cases':len(rows),
            'association_truth_counts':dict(Counter(str(r['ground_truth_correlated']) for r in rows)),
            'by_dimension':groups,'scope':'Supporting within-component/split descriptions; groups overlap across dimensions and are not independent incidents. No pooled primary/uncertainty score or empirical model result from source checks.'}
