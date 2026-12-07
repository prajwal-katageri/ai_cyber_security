export type User={id:number;username:string;email:string;role:'admin'|'analyst'|'viewer'};
export type EventRecord={id:number;timestamp:string;source_ip?:string;destination_ip?:string;protocol?:string;event_type:string;username?:string;severity:string;threat_score:number;source:string;simulated:boolean};
export type Incident={id:number;title:string;severity:string;threat_score:number;status:string;source_ip?:string;username?:string;event_count:number;created_at:string};
