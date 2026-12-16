import argparse
from tools.link_evaluation import build_link_truth

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--dataset',default='data/architecture_v4/tasks.json');p.add_argument('--output',default='data/architecture_v4/links_v1.json')
    a=p.parse_args();r=build_link_truth(a.dataset,a.output);print('Annotated',len(r['cases']),'cases;',sum(len(c['links']) for c in r['cases'].values()),'supported interactions.')
