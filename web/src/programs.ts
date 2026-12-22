/** What a visitor can type at each of the machine's programs. guest.test.ts types all of it. */
export interface Line {
  /** What the button says. */
  name: string;
  type: string;
  /** Something the reply contains. */
  says?: string;
}

/** The world in 18 rows of 64, with the Pacific in the middle. A mark is heavier where more quakes fell. */
const MAP = `WITH RECURSIVE x(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM x WHERE i<63), y(j) AS (SELECT 0 UNION ALL SELECT j+1 FROM y WHERE j<17), c AS (SELECT CAST((lon+360)%360/5.625 AS INT) AS i, CAST((90-lat)/10 AS INT) AS j, count(*) AS n FROM quakes GROUP BY 1,2) SELECT group_concat(CASE WHEN n IS NULL THEN ' ' WHEN n<4 THEN '.' WHEN n<12 THEN 'o' ELSE '@' END,'') AS "0 to 360 degrees east" FROM (SELECT j,i,n FROM y,x LEFT JOIN c USING(i,j) ORDER BY j,i) GROUP BY j;`;

/** For SQLite, over the USGS list in data/quakes.csv. */
export const queries: Line[] = [
  { name: "The five strongest", type: "SELECT day, mag, place FROM quakes ORDER BY mag+0 DESC LIMIT 5;" },
  { name: "Draw the Ring of Fire", type: MAP, says: "0 to 360" },
  { name: "Per decade", type: "SELECT substr(day,1,3)||'0s' AS decade, count(*) AS n, max(mag+0) AS top, printf('%.*c', count(*)/6, '#') AS chart FROM quakes GROUP BY 1;" },
  { name: "In Japan", type: "SELECT day, mag, depth, place FROM quakes WHERE place LIKE '%Japan%' ORDER BY mag+0 DESC LIMIT 6;" },
  { name: "Add an index", type: "CREATE INDEX by_mag ON quakes(mag);" },
];

/** For Lua's own prompt. */
export const songs: Line[] = [
  { name: "Primes", type: "for n=2,60 do local p=true for d=2,n-1 do if n%d==0 then p=false end end if p then io.write(n,' ') end end print()", says: "2 3 5 7 11 13" },
  { name: "Mandelbrot", type: "for y=-1,1,.125 do local s='' for x=-2,.6,.045 do local a,b,n=0,0,0 while a*a+b*b<4 and n<40 do a,b,n=a*a-b*b+x,2*a*b+y,n+1 end s=s..(' .:-=+*#%@'):sub(n//4.1+1|0,n//4.1+1|0) end print(s) end", says: "@@@@@" },
  { name: "Write a file", type: "io.open('/data/note.txt','w'):write('kept on ext4\\n'):close() print(io.open('/data/note.txt'):read('a'))", says: "kept on ext4" },
  { name: "Who am I?", type: "print(io.open('/proc/self/status'):read('a'))", says: "Pid" },
];

/** For FrankenOS's own console. */
export const tour: Line[] = [
  { name: "Start a service", type: "start", says: "ready=true" },
  { name: "Ask it something", type: "ping 42", says: "reply" },
  { name: "Kill it and start another", type: "restart", says: "signal=9" },
  { name: "Two workers, one pipe", type: "tree", says: "stages=2/2" },
  { name: "Cancel both", type: "cancel", says: "refunded=" },
  { name: "Stop the service", type: "stop", says: "stop id=" },
  { name: "Save a file", type: "save plan ship it on friday", says: "plan" },
  { name: "Reboot", type: "reboot", says: "reboot jobs=" },
  { name: "Is it still there?", type: "cat plan", says: "ship it on friday" },
  { name: "Read the audit log", type: "witness", says: "kind=" },
  { name: "Ask the past", type: "atlas 2", says: "atlas" },
];
