# Changelog

All notable changes to noctis are documented here.
## [0.5.0] — 2026-12-05

### Bug fixes

- **feeds:** Guard http-security-headers negated matches on probe status (#2285)
- **CVE-2017-12149:** JBoss ReadOnlyAccessFilter — in-band deserialization proof (#2289)

### Features

- **CVE-2013-3215:** VTiger CRM — SOAP validateSession() empty-session authentication bypass (#2234)
- **CVE-2013-7137:** Burden — burden_user_rememberme cookie authentication bypass (#2235)
- **CVE-2014-1903:** FreePBX — admin/config.php API handler arbitrary PHP function call (#2236)
- **babygekko:** BabyGekko login-form XSS (CVE-2012-5700) + index.php app LFI (CVE-2012-5699) (#2237)
- **CVE-2014-5082:** Sphider — admin.php site_id SQL injection (#2238)
- **CVE-2014-4741:** Artifectx xClassified — ads.php 'catid' SQL injection (#2239)
- **CVE-2005-4875:** TYPO3 — misc/phpcheck debug script information disclosure (#2241)
- **CVE-2014-9095:** Raritan Power IQ — /license/records sort SQL injection (#2243)
- **CVE-2014-2847:** Construtiva CIS Manager — default.asp 'TroncoID' SQL injection (#2244)
- **CVE-2014-1854:** WordPress AdRotate — clicktracker.php track SQL injection (#2245)
- **CVE-2013-7034:** LiveZilla — livezilla cookie PHP object injection (#2246)
- **CVE-2014-8363, CVE-2014-8364:** WordPress Spreadsheet (wpSS) — ss_handler.php ss_id SQL injection + XSS (#2247)
- **CVE-2014-4960:** Joomla YouTube Gallery — listid SQL injection (#2248)
- **CVE-2014-4307, CVE-2014-4306:** WebTitan — categories-x.php sortkey SQLi + logs-x.php path traversal (#2249)
- **CVE-2014-9173:** WordPress Google Doc Embedder — view.php gpid SQL injection (#2250)
- **CVE-2013-10033:** Kimai — db_restore.php unauthenticated backup utility (#2251)
- **CVE-2014-6037:** ManageEngine EventLog Analyzer — agentUpload zip traversal JSP upload (#2253)
- **CVE-2014-4725:** WordPress MailPoet Newsletters — unauthenticated theme upload RCE (#2252)
- **CVE-2014-2081:** VTLS Virtua — InfoStation.cgi login SQL injection (#2254)
- **CVE-2008-7155:** NetRisk — change_submit.php unauthenticated password change (#2255)
- **CVE-2009-1503:** Tiger DMS — login.php SQL injection authentication bypass (#2257)
- **CVE-2009-4427:** PhpLDAPadmin — cmd.php cmd local file inclusion (#2256)
- **CVE-2009-1670:** TCPDB — user/index.php administration page without authentication (#2258)
- **CVE-2009-3702:** PHP-Calendar — update08.php / update10.php configfile file inclusion (#2259)
- **CVE-2008-6189:** GForge — 'offset' parameter stacked-query SQL injection (#2260)
- **CVE-2009-1658:** Realty Web-Base — admin/admin.php SQL injection authentication bypass (#2261)
- **pixie-cms:** Referer SQL injection (CVE-2009-1066) + x reflected XSS (CVE-2009-1067) (#2262)
- **CVE-2008-2633:** Joomla! JoomRadio — id UNION SQL injection (#2263)
- **CVE-2007-5233:** Deonix Web Template Management — readmore id UNION SQL injection (#2264)
- **CVE-2008-6104:** A4Desk Event Calendar — admin/index.php eventid UNION SQL injection (#2265)
- **CVE-2009-0727:** Taifajobs — jobdetails.php jobid UNION SQL injection (#2266)
- **CVE-2009-0451:** SkaLinks — admin login / adminname cookie SQL injection auth bypass (#2267)
- **CVE-2009-2557:** Admin News Tools — system/download.php fichier directory traversal (#2268)
- **CVE-2008-6425:** ComicShout — news.php news_id UNION SQL injection (#2269)
- **CVE-2009-0448:** Syntax Desktop — preview.php synTarget directory traversal (#2270)
- **CVE-2008-7047, CVE-2008-7049:** NatterChat — admin/home.asp access + login.asp SQLi (#2271)
- **CVE-2009-3541:** PHPGenealogie — CoupleDB.php DataDirectory remote file inclusion (#2272)
- **CVE-2009-2618:** MDPro — Surveys (polls) module pollID UNION SQL injection (#2273)
- **CVE-2009-1510:** KoschtIT Image Gallery — ki_base file directory traversal (#2274)
- **CVE-2009-3062:** PHP Live! — message_box.php deptid SQL injection (#2275)
- **CVE-2008-6368:** Chipmunk Guestbook — index.php start SQL injection (#2277)
- **CVE-2009-4889:** PHP-Fusion Book Panel — books.php bookid SQL injection (#2276)
- **CVE-2009-2176:** Fuzzylime (cms) — confirm.php / display.php local file inclusion (#2278)
- **CVE-2009-3510:** LinkSpheric — viewListing.php listID SQL injection (#2279)
- **CVE-2008-7087:** OpenPro — LIBPATH remote file inclusion (#2280)
- **nullam-blog:** Nullam Blog 0.1.2 — p/s file read, register SQLi, error-page XSS (CVE-2009-3664/3665/3666) (#2281)
- **CVE-2008-3861:** PhpMyRealty — pages.php / search.php UNION SQL injection (#2284)
- **CVE-2009-1486:** Flatchat — pmscript.php local file inclusion (#2282)
- **CVE-2003-0286:** Snitz Forums 2000 — register.asp SQL injection (#2283)
- **CVE-2009-4204, CVE-2009-4205:** Flashlight Free Edition — read.php SQLi + admin.php LFI (#2286)
- **CVE-2009-4082:** Outreach Project Tool — Forum_Include CRM_path remote file inclusion (#2288)
- **CVE-2009-2762:** WordPress wp-login.php key[] password reset bypass (#2287)
- **CVE-2009-0825:** TinX/cms — system/rss.php id SQL injection (#2291)
- **CVE-2009-2262:** MyioSoft AjaxPortal — install/di.php pathtoserverdata remote file inclusion (#2293)
- **CVE-2009-4360:** XOOPS Content module — index.php id SQL injection (#2295)
- `noctis feeds update` + cargo-first README/site and SEO (#2292)

## [0.4.0] — 2026-12-03

### Bug fixes

- **feeds:** Use dot notation for stored results in conditions (resp.status, not resp_status) (#1155)

### CI/CD

- README badges for vulnerability tests and CVEs, refreshed on main (#812)

### Documentation

- **pages:** Landing badge v0.2 → v0.3 (#810)
- **readme:** Cache-bust the counter badge URLs (#813)
- **site:** SEO — home title, social cards, sitemap, JSON-LD, Search Console (#1989)

### Features

- **CVE-2019-19781:** Netscaler — Citrix ADC/Gateway directory traversal
- **CVE-2021-3129:** Laravel — Ignition debug-mode RCE (#815)
- **CVE-2017-5638:** Add detection feed and test infrastructure (#816)
- **hfs:** Add CVE-2014-6287 — Rejetto HFS < 2.3c RCE detection (#817)
- **vcenter-vsan:** Add CVE-2021-22005 VMware vCenter arbitrary file upload (#818)
- **drupal:** Add CVE-2018-7600 Drupalgeddon2 RCE feed + mock (#819)
- **CVE-2020-5902:** F5 BIG-IP TMUI unauthenticated RCE (#820)
- **weblogic:** CVE-2019-2725 wls-wsat XMLDecoder RCE detection (#821)
- **forgerock-openam:** Add CVE-2021-35464 feed, mock, inventory, playbook (#822)
- **CVE-2021-45046:** Apache Log4j2 RCE detection feed (#823)
- **CVE-2019-3396:** Confluence Widget Connector file read detection feed (#824)
- **CVE-2023-27350:** PaperCut SetupCompleted auth bypass detection feed (#825)
- **CVE-2021-21972:** VSphere Client vropspluginui exposure detection feed (#826)
- **CVE-2022-40684:** Fortinet admin API auth bypass detection feed (#827)
- **CVE-2018-0296:** Cisco ASA WebVPN file inclusion detection feed (#829)
- **CVE-2021-37415:** ManageEngine ServiceDesk Plus auth bypass detection feed (#830)
- **CVE-2019-1653:** Cisco RV320/RV325 config disclosure detection feed (#831)
- **CVE-2019-7481:** SonicWall SRA 4600 pre-auth SQL injection detection feed (#832)
- **CVE-2017-12615:** Apache Tomcat writable PUT detection feed (#833)
- **CVE-2021-32030:** ASUS GT-AC2900 auth bypass detection feed (#834)
- **CVE-2021-33045:** Dahua IPC/VTH/VTO authentication bypass detection feed (#835)
- **CVE-2022-24112:** Apache APISIX batch-requests auth bypass detection feed (#836)
- **CVE-2015-1427:** Elasticsearch Groovy sandbox bypass detection feed (#837)
- **CVE-2023-36845:** Juniper J-Web PHP env injection detection feed (#838)
- **CVE-2022-22947:** Spring Cloud Gateway Actuator SpEL injection detection feed (#840)
- **CVE-2022-30525:** Zyxel firewall unauthenticated ZTP handler command injection (#843)
- **CVE-2020-12641:** Roundcube installer command-injection detection (#844)
- **CVE-2022-44877:** CentOS Web Panel unauthenticated RCE detection (#846)
- **CVE-2012-3152:** Oracle Reports rwservlet unauthenticated diagnostic exposure (#847)
- **CVE-2021-20090:** Buffalo WSR-2533DHPL2 path traversal auth bypass (#848)
- **CVE-2016-3088:** ActiveMQ — fileserver file write (#849)
- **CVE-2020-25213:** WP File Manager unauthenticated elFinder upload (inert write-then-read) (#850)
- **CVE-2018-6530:** D-Link DIR-8xx unauthenticated SOAP command injection (#851)
- **CVE-2017-5689:** Intel AMT — empty-response Digest auth bypass (#854)
- **CVE-2016-1555:** NETGEAR WNAP320 — command injection (#858)
- **CVE-2020-13927:** Apache Airflow — experimental API auth bypass (#859)
- **CVE-2019-16278:** Nostromo nhttpd — path traversal RCE (#860)
- **CVE-2010-2861:** Adobe ColdFusion directory traversal file read (#861)
- **CVE-2019-7256:** Linear eMerge E3 — command injection (#862)
- **CVE-2019-3929:** Barco/Crestron AirMedia — command injection (#863)
- **CVE-2021-36260:** Hikvision — webLanguage input-handling flaw detection (#864)
- **CVE-2019-16759:** Add vBulletin widget_php RCE detection feed and test infra (#865)
- **CVE-2019-7195:** Add QNAP Photo Station path traversal feed + test infra (#866)
- **CVE-2020-25223:** Add Sophos UTM WebAdmin preauth RCE detection feed + test infra (#868)
- **CVE-2023-38035:** Add Ivanti Sentry MICS auth-bypass detection feed and test infra (#869)
- **CVE-2019-9670:** Add Zimbra Autodiscover XXE file-read feed and test infra (#871)
- **CVE-2019-11580:** Add Atlassian Crowd pdkinstall RCE detection feed and test infra (#872)
- **CVE-2007-3010:** Add Alcatel-Lucent OmniPCX masterCGI RCE detection + test infra (#874)
- **CVE-2020-16846:** SaltStack salt-api shell injection RCE feed + test infra (#875)
- **CVE-2015-1635:** Add Microsoft HTTP.sys MS15-034 Range RCE feed + test infra (#876)
- **CVE-2019-16920:** Add D-Link RCE detection feed and test infrastructure (#878)
- **CVE-2016-10033:** Add PHPMailer mail() injection RCE detection feed and test infrastructure (#881)
- **CVE-2018-14933:** Add NUUO NVRmini RCE detection feed and test infrastructure (#882)
- **CVE-2022-29464:** Add WSO2 arbitrary file upload RCE detection feed and test infrastructure (#883)
- **CVE-2021-44529:** Add Ivanti EPM CSA code-injection RCE detection feed and test infrastructure (#884)
- **CVE-2020-6207:** Add SAP Solution Manager unauth RCE detection feed and test infrastructure (#890)
- **CVE-2018-15961:** Add Adobe ColdFusion file-upload RCE detection feed and test infrastructure (#891)
- **CVE-2017-1000486:** Add Primefaces EL-injection RCE detection feed and test infrastructure (#893)
- **CVE-2021-20038:** SonicWall SMA100 pre-auth httpd/CGI stack buffer overflow (#896)
- **CVE-2017-15944:** PAN-OS unauthenticated RCE (auth bypass + command injection) (#897)
- **CVE-2023-0669:** GoAnywhere MFT License Response Servlet pre-auth exposure (#898)
- **CVE-2021-34473:** Exchange ProxyShell pre-auth path-confusion detection (#899)
- **CVE-2020-0796:** SMBGhost — safe SMBv3.1.1 compression fingerprint (#900)
- **CVE-2018-13379:** FortiOS SSL VPN credentials disclosure detection feed (#828)
- **CVE-2018-11776:** Apache Struts2 S2-057 OGNL namespace injection detection feed (#839)
- **CVE-2017-12617:** Tomcat writable DefaultServlet JSP upload detection (#841)
- **CVE-2017-9791:** Struts2 S2-053 OGNL injection detection feed (#842)
- **CVE-2018-20062:** ThinkPHP 5.0.x invokefunction unauthenticated RCE (#845)
- **CVE-2020-8515:** DrayTek Vigor unauth OS command injection detection (#852)
- **CVE-2021-44515:** ManageEngine Desktop Central — auth bypass (#853)
- **CVE-2020-25506:** D-Link DNS-320 — command injection (#855)
- **CVE-2020-8657:** EyesOfNetwork — hardcoded API key auth bypass (#856)
- **CVE-2020-9054:** Zyxel NAS weblogin.cgi pre-auth command injection (#857)
- **CVE-2018-10562:** Add Dasan GPON RCE detection feed and test infrastructure (#867)
- **CVE-2017-7921:** Add Hikvision auth-bypass detection feed and test infra (#870)
- **CVE-2018-11138:** Add Quest KACE SMA orgid command injection feed + test infra (#873)
- **CVE-2021-44077:** Add Zoho ManageEngine ServiceDesk Plus RCE detection feed and test infrastructure (#877)
- **CVE-2021-22502:** Add Micro Focus OBR RCE detection feed and test infrastructure (#879)
- **CVE-2018-1273:** Add Spring Data Commons SpEL RCE detection feed and test infrastructure (#880)
- **CVE-2021-1497:** Add Cisco HyperFlex command-injection RCE detection feed and test infrastructure (#885)
- **CVE-2017-7269:** Add IIS 6.0 WebDAV RCE detection feed and test infrastructure (#886)
- **CVE-2021-38647:** Add Microsoft OMI (OMIGOD) auth-bypass RCE detection feed and test infrastructure (#887)
- **CVE-2021-40539:** Add Zoho ManageEngine ADSelfService Plus auth-bypass detection feed and test infrastructure (#888)
- **CVE-2019-7192:** Add QNAP QTS Photo Station RCE detection feed and test infrastructure (#889)
- **CVE-2021-1498:** Add Cisco HyperFlex command-injection RCE detection feed and test infrastructure (#892)
- **CVE-2020-14750:** Add Oracle WebLogic auth-bypass detection feed and test infrastructure (#894)
- **CVE-2015-3306:** ProFTPd mod_copy unauth SITE CPFR/CPTO file-copy detection (#895)
- **CVE-2021-35587:** Oracle Access Manager — unauthenticated OpenSSO Agent exposure detection (#901)
- **CVE-2020-7961:** Liferay — unauthenticated JSONWS invoker exposure (inert) (#902)
- **CVE-2017-12149:** JBoss — inert HTTPInvoker /invoker/readonly exposure detection (#904)
- **CVE-2015-7450:** WebSphere — inert SOAP connector deserialization exposure fingerprint (#905)
- **CVE-2020-15505:** MobileIron — inert unauthenticated LogService exposure detection (#906)
- **CVE-2018-0171:** Cisco Smart Install — safe SMI exposure fingerprint (#903)
- **CVE-2016-3081:** Struts S2-032 — DMI method: OGNL RCE (arithmetic-collapse proof) (#990)
- **dlink-nas-sharing-backdoor-rce:** D-Link DNS/DNR NAS — nas_sharing.cgi backdoor + command injection (CVE-2024-3272, CVE-2024-3273) (#998)
- **CVE-2020-1938:** Tomcat AJP Ghostcat — read /WEB-INF/web.xml over AJP13 (#1034)
- **CVE-2019-5418:** Rails — Action View Accept-header file disclosure (#1020)
- **CVE-2015-3035:** TP-Link /login/ path traversal file read (#984)
- **smart-install-protocol-misuse:** Benign OOB proof of SMI command execution (#1101)
- **php-cgi:** CVE-2012-1823 query-string argument injection RCE (#1116)
- **CVE-2022-0543:** Redis Debian Lua sandbox escape RCE (#1161)
- **CVE-2019-16057:** D-Link DNS-320 — login_mgr.cgi command injection (#1149)
- **CVE-2015-4852:** WebLogic T3 Commons-Collections deserialization RCE (#1166)
- **CVE-2017-9805:** Apache Struts S2-052 REST XStream deserialization RCE (#1263)
- **CVE-2020-17530:** Apache Struts2 — S2-061 forced double OGNL evaluation RCE (#1125)
- **CVE-2019-6340:** Drupal 8 REST/HAL unserialize RCE (SA-CORE-2019-003) (#1214)
- **CVE-2017-17562:** GoAhead CGI LD_PRELOAD environment injection (#1269)
- **CVE-2014-0160:** OpenSSL Heartbleed — confirmed TLS heartbeat over-read (#1305)
- **CVE-2016-20017:** D-Link DSL-2750B — login.cgi command injection (#1315)
- **jboss:** Unauthenticated EJBInvokerServlet / JMXInvokerServlet deserialization (CVE-2012-0874, CVE-2013-4810) (#1373)
- **CVE-2015-7754:** Juniper ScreenOS backdoor password (Telnet + SSH) (#1390)
- **cisco-ucs-manager-shellshock:** Cisco UCS Manager — Shellshock RCE via isSamInstalled.cgi (CVE-2014-6271, CVE-2014-6278) (#1394)
- **CVE-2016-10174:** NETGEAR WNR2000 unauthenticated serial leak (password-recovery / RCE chain) (#1399)
- **zyxel-nas-favicon-auth-bypass:** Zyxel NAS — /cmd,/ck6fup6/ favicon.ico auth bypass (#1429)
- **sap-netweaver:** SAP NetWeaver AS Java — unauthenticated Web Dynpro user disclosure (CVE-2016-2388, CVE-2016-3973) (#1498)
- **CVE-2009-0545:** ZeroShell — kerbynet x509List command injection (#1509)
- **CVE-2018-19276:** OpenMRS — REST XStream deserialization RCE (#1512)
- **CVE-2016-10107:** WD My Cloud — unauthenticated command injection (#1833)
- **CVE-2011-2523:** Vsftpd 2.3.4 — backdoor shell, benign RCE proof (#1834)
- **CVE-2016-5674:** NUUO NVRmini 2 — debugging center command injection (#1835)
- **terramaster-tos-makecvs-rce:** TerraMaster TOS makecvs.php unauthenticated command injection (#1836)
- **CVE-2019-10692:** WP Google Maps — REST API unauthenticated SQLi (#1838)
- **CVE-2016-2004:** HPE Data Protector — unauthenticated EXEC_CMD RCE (#1839)
- **CVE-2014-3704:** Drupal 7 Drupalgeddon SQLi — DB-computed md5 proof (#1840)
- **terramaster:** TOS webNasIPS admin hash disclosure (CVE-2022-24990 + 2) (#1841)
- **CVE-2017-5521:** NETGEAR routers — passwordrecovered.cgi admin password disclosure (#1842)
- **CVE-2014-3120:** Elasticsearch < 1.2 dynamic MVEL scripting RCE (#1843)
- **CVE-2018-9206:** JQuery-File-Upload — unauthenticated PHP upload RCE (#1844)
- **CVE-2018-14847:** MikroTik RouterOS — Winbox unauthenticated file read (#1845)
- **CVE-2020-10220:** RConfig — commands.inc.php unauthenticated SQLi (#1846)
- **CVE-2009-3960:** Adobe BlazeDS / ColdFusion AMFX XXE file read (#1847)
- **CVE-2019-11043:** PHP-FPM env_path_info underflow — nginx PATH_INFO reachability + version (#1849)
- **jboss:** Jmx-console / web-console verb tampering auth bypass + status disclosure (#1850)
- **CVE-2021-42237:** Sitecore XP — Report.ashx pre-auth deserialization RCE (#1851)
- **CVE-2020-7247:** OpenSMTPD — smtp_mailaddr sender injection RCE (#1852)
- **CVE-2020-10189:** ManageEngine Desktop Central — FileStorage deserialization RCE (OOB-confirmed) (#1853)
- **CVE-2018-15745:** Argus Surveillance DVR — WEBACCOUNT.CGI directory traversal (#1854)
- **CVE-2017-7615:** MantisBT — verify.php pre-auth password reset (#1855)
- **CVE-2017-9822:** DotNetNuke — DNNPersonalization cookie deserialization (#1856)
- **CVE-2019-10068:** Kentico CMS — Staging SyncServer .NET deserialization RCE (#1857)
- **CVE-2015-8562:** Joomla! — session object injection RCE (User-Agent / X-Forwarded-For) (#1858)
- **CVE-2016-6601:** WebNMS Framework — FetchFile path traversal file read (#1859)
- **CVE-2018-11759:** Apache mod_jk — access control bypass via ';' (#1861)
- **CVE-2014-100005:** D-Link DIR — diagnostic.php command injection (#1862)
- **CVE-2020-0618:** SSRS — ReportViewer ViewState deserialization RCE (OOB exploit) (#1863)
- **CVE-2017-1000028:** Oracle GlassFish overlong UTF-8 directory traversal (#1864)
- **CVE-2019-17506:** D-Link DIR — getcfg.php authorization bypass (#1865)
- **CVE-2019-12725:** ZeroShell — kerbynet x509type/User command injection (#1866)
- **CVE-2014-2321:** ZTE F460/F660 — web_shell_cmd.gch backdoor command execution (#1867)
- **CVE-2024-29973:** Zyxel NAS — setCookie pre-auth code injection (#1868)
- **CVE-2018-17153:** WD My Cloud — cgi_get_ipv6 authentication bypass (#1869)
- **dahua:** Config download + pass-the-hash login (CVE-2017-7925, CVE-2017-7927) (#1870)
- **CVE-2004-2687:** DistCC daemon — unauthenticated command execution (#1871)
- **CVE-2015-7501:** JBoss JMXInvokerServlet — Commons-Collections deserialization RCE (#1872)
- **CVE-2012-3153:** Oracle Reports — rwservlet PARSEQUERY database credential disclosure (#1873)
- **CVE-2012-2122:** MySQL / MariaDB — authentication bypass (memcmp) (#1874)
- **CVE-2010-1870:** Apache Struts2 S2-005 — OGNL parameter-name RCE (benign in-JVM marker) (#1875)
- **majordomo2:** Mj_wwwusr help directory traversal (CVE-2011-0049, CVE-2011-0063) (#1876)
- **web-inf-dot-encoding-disclosure:** Jetty / Jira — /%2e/WEB-INF/ web.xml disclosure (#1877)
- **amcrest:** Sha1Account1 unauthenticated credential disclosure (CVE-2017-8229 + 5) (#1878)
- **CVE-2019-19492:** FreeSWITCH mod_event_socket — default password login + api proof (#1879)
- **rconfig-search-sqli:** RConfig ≤ 3.9.4 — unauthenticated searchField SQLi (CVE-2020-10546/10547/10548/10549) (#1880)
- **prestashop-bamegamenu-rce:** PrestaShop Mega Menu — ajax_phpcode.php unauthenticated PHP code injection (CVE-2018-8823, CVE-2018-8824) (#1881)
- **CVE-2018-17207:** WordPress Duplicator — leftover installer RCE (version-gated, non-destructive) (#1882)
- **lighttpd-host-header-docroot-traversal:** Lighttpd < 1.4.35 — unchecked Host header, mod_mysql_vhost SQLi file read (CVE-2014-2323, CVE-2014-2324) (#1883)
- **CVE-2017-14942:** Intelbras WRN — cookie authentication bypass (RouterCfm.cfg download) (#1884)
- **CVE-2017-12611:** Apache Struts2 S2-053 — Freemarker OGNL injection RCE (#1885)
- **CVE-2021-21307:** Lucee — imgProcess.cfm unauthenticated RCE (self-deleting CFML proof) (#1886)
- **CVE-2021-33564:** Dragonfly gem — argument injection file read (#1887)
- **CVE-2018-9995:** Multiple DVR products — uid=admin cookie authentication bypass (#1888)
- **CVE-2016-5649:** NETGEAR DGN2200/DGND3700 — BSW_cxttongr.htm admin password disclosure (#1889)
- **CVE-2020-5849:** Unraid OS 6.8.0 — Web UI auth_request.php whitelist bypass (#1890)
- **CVE-2014-2120:** Cisco ASA — WebVPN login page XSS (#1891)
- **CVE-2018-10822:** D-Link DIR/DWR — /uir// directory traversal file read (#1892)
- **CVE-2010-20103:** ProFTPD 1.3.3c — HELP ACIDBITCHEZ backdoor root shell (#1893)
- **CVE-2020-24949:** PHP-Fusion — downloads.php cat_id PHP code injection RCE (#1894)
- **CVE-2017-8225:** WIFICAM cameras — pre-auth system.ini credential disclosure (#1895)
- **CVE-2015-2996:** SysAid Help Desk — getGfiUpgradeFile directory traversal file read (#1896)
- **CVE-2020-15568:** TerraMaster TOS exportUser.php unauthenticated RCE (#1897)
- **CVE-2015-1503:** IceWarp Mail Server — css.php / minimizer directory traversal file read (#1898)
- **CVE-2017-9833:** IP cameras (Boa) — wapopen / wappwd directory traversal file read (#1899)
- **generic-http-param-dir-traversal:** Generic URL-parameter directory traversal / file inclusion (CVE-2005-3947 + 49) (#1901)
- **CVE-2019-7139:** Magento — unauthenticated SQLi in product synchronize action (#1902)
- **CVE-2017-16562:** WordPress UserPro — up_auto_log admin authentication bypass (#1903)
- **CVE-2022-26148:** Grafana — Zabbix datasource password disclosure in bootData (#1904)
- **CVE-2020-15227:** Nette Framework — MicroPresenter callback code injection RCE (#1905)
- **CVE-2017-16894:** Laravel — .env environment file disclosure (#1906)
- **CVE-2019-8903:** Total.js — %2e%2e static-file directory traversal file read (#1907)
- **servicedesk-plus-fosagent-file-download:** ManageEngine ServiceDesk Plus — fosagent arbitrary file download (CVE-2017-11511, CVE-2017-11512) (#1908)
- **CVE-2017-5982:** Kodi — /image/ thumbnail handler arbitrary file disclosure (#1909)
- **CVE-2022-21371:** Oracle WebLogic — .//WEB-INF/ deployment descriptor disclosure (#1910)
- **CVE-2022-24716:** Icinga Web 2 — /lib/ static asset path traversal file read (#1911)
- **CVE-2019-8442:** Atlassian Jira — /s/<x>/_/ META-INF / WEB-INF information disclosure (#1912)
- **CVE-2021-41381:** Payara Micro — /.//WEB-INF/ resource disclosure (#1913)
- **malicious-polyfill-cdn:** Web page embedding the malicious polyfill.io CDN (CVE-2024-38526, CVE-2024-38537) (#1914)
- **CVE-2018-10735:** Nagios XI < 5.4.13 — NagiosQL unauthenticated SQLi (read-only md5 proof) (#1915)
- **CVE-2022-31793:** ARRIS routers — muhttpd a/<path> arbitrary file read (#1917)
- **CVE-2014-2962:** Belkin router — webproc getpage directory traversal file read (#1918)
- **CVE-2010-4769:** Joomla! com_jimtawl — task local file inclusion (#1919)
- **dlink-dsl-2888a-auth-bypass-rce:** D-Link DSL-2888A — auth bypass + execute_cmd.cgi RCE (#1920)
- **CVE-2010-1602:** Joomla! ZiMB Comment 'controller' LFI — file read + include-sink proof (#1921)
- **CVE-2025-1338:** NUUO — handle_config.php command injection (#1922)
- **CVE-2013-7091:** Zimbra — /res/ skin parameter LFI (#1923)
- **CVE-2021-28169:** Jetty — ConcatServlet /%2557EB-INF/ web.xml disclosure (#1925)
- **CVE-2015-2196:** WordPress Spider Event Calendar — cat_id UNION SQLi (DB-computed marker) (#1926)
- **CVE-2015-8398:** Confluence — REST API session/check reflected XSS (#1927)
- **CVE-2021-4191:** GitLab — GraphQL unauthenticated user enumeration (#1928)
- **CVE-1999-0527:** FTP — directory writeable by the anonymous account (#1929)
- **nfs-world-readable-export:** NFS share exported to everyone — mount + READDIR proof (CVE-1999-0554, CVE-1999-0548) (#1930)
- **CVE-2019-13473:** TELESTAR internet radio — Telnet root:password with shell proof (#1931)
- **drobopix-demo-rce:** Drobo DroboPix — demo API unauthenticated command injection (CVE-2018-14706) (#1932)
- **CVE-2023-26613:** D-Link DIR-823G — /EXCU_SHELL unauthenticated RCE (#1933)
- **CVE-2019-19843:** Ruckus Unleashed — wps_tool_cache rpmkey admin credential disclosure (#1934)
- **CVE-2013-6955:** Synology DSM imageSelector.cgi SLICEUPLOAD RCE (#1935)
- **CVE-2018-1160:** Netatalk — DSI OpenSession out-of-bounds write (reflected server quantum) (#1936)
- **CVE-2014-9222:** Allegro RomPager Misfortune Cookie — URL-buffer overwrite proof (#1937)
- **hp-data-protector-exec-bar-rce:** HP Data Protector — unauthenticated EXEC_BAR RCE (#1938)
- **CVE-2014-3418:** Infoblox NetMRI — login.tdf skipjackUsername command injection (#1939)
- **seagate-blackarmor:** Seagate BlackArmor NAS — backupmgt unauthenticated root command injection (#1940)
- **CVE-2013-5400:** IBM Platform Symphony DE — built-in cookie authentication bypass (#1941)
- **CVE-2013-5122:** Cisco Linksys — port 8083 admin authentication bypass (#1942)
- **espocrm-installer-reinstall-xss:** EspoCRM install/index.php — installer re-open + reflected XSS (CVE-2014-7986/7987) (#1943)
- **CVE-2014-9727:** AVM FRITZ!Box webcm var:lang command injection (#1947)
- **status2k:** Status2K — unauthenticated multies eval() RCE + login.php XSS (#1949)
- **netflow-analyzer-file-download:** ManageEngine NetFlow Analyzer — unauthenticated arbitrary file download (#1946)
- **CVE-2014-1905:** WordPress VideoWhisper Live Streaming — reflected XSS proof (#1944)
- **ossim-av-centerd-soap-rce:** AlienVault OSSIM av-centerd — unauthenticated SOAP root command injection (#1950)
- **yealink-sip-t38g-default-credentials:** Yealink SIP-T38G VoIP phone — default web credentials (#1951)
- **CVE-2016-0956:** Adobe AEM / Apache Sling POST servlet — /etc node disclosure (non-destructive) (#1900)
- **CVE-2015-2080:** Eclipse Jetty — JetLeak shared buffers information leakage (#1952)
- **CVE-2013-1599:** D-Link DCS IP cameras — rtpd.cgi unauthenticated command injection (#1953)
- **datum-psm:** Datum Systems PSM satellite modem default admin/admin web login (CVE-2014-2950) (#1948)
- **CVE-2025-34117:** Netcore/Netis routers — UDP 53413 backdoor root command execution (#1945)
- **CVE-2008-7164:** Shareaza — update notification spoofing (version check) (#1954)
- **CVE-2014-8877:** WordPress CM Download Manager — CMDsearch PHP code injection (#1955)
- **CVE-2009-3711:** Httpdx — h_handlepeer() buffer overflow (version check) (#1956)
- **CVE-2010-0359:** Zeus Web Server — SSL2_CLIENT_HELLO buffer overflow (version check) (#1957)
- **CVE-2010-20059:** FreeNAS — exec_raw.php unauthenticated command execution (#1959)
- **gscripts-dns-tools-dig-rce:** GScripts.net DNS Tools — dig.php unauthenticated command injection (#1958)
- **CVE-2009-20006:** OsCommerce — file_manager.php unauthenticated file upload RCE (#1960)
- **CVE-2018-14019:** Vicon network cameras — default credentials root:system (#1963)
- **CVE-2011-10017:** Snort Report — nmap.php/nbtscan.php command injection (#1962)
- **CVE-2009-4519:** Ortro < 1.3.4 — authenticated path traversal + version fallback (#1961)
- **axis-camera-srv-auth-bypass:** Axis cameras — .srv authorization bypass (CVE-2018-10661 chain) (#1964)
- **CVE-2017-12574:** PLANEX CS-W50HD — hardcoded web credentials (#1966)
- **CVE-2017-14421:** D-Link DIR-850L — Telnet backdoor account Alphanetworks (#1967)
- **terramaster-tos-logtable-rce:** TerraMaster TOS <= 3.1.03 — logtable.php unauthenticated command injection (#1965)
- **CVE-2018-11094:** Intelbras NCLOUD 300 — unauthenticated settings export (auth bypass) (#1969)
- **CVE-2018-20377:** Orange Livebox — unauthenticated Wi-Fi credential disclosure (#1968)
- **homematic-ccu2-rega-script-rce:** HomeMatic CCU2 — unauthenticated ReGa script RCE (CVE-2018-7297) (#1972)
- **CVE-2018-12924:** Sollae Systems devices — Telnet console default password / no password (#1971)
- **CVE-2018-12925:** Lantronix device server — Telnet console without password (#1974)
- **asustor-adm-snmp-password-disclosure:** ASUSTOR ADM — unauthenticated SNMP password disclosure (CVE-2018-12318) (#1975)
- **CVE-2018-14018:** Lantronix device servers — Telnet default privileged password 'system' (#1973)
- **CVE-2018-18472:** WD My Book Live — unauthenticated REST language_configuration RCE (#1977)
- **yabb-1-gold-imsend-xss:** YaBB 1 Gold SP 1.3.2 — reflected XSS in YaBB.pl imsend (CVE-2004-2402, CVE-2004-2403) (#1978)
- **lutron-telnet-default-credentials:** Lutron — Telnet integration default credentials (CVE-2018-11629, -11681, -11682) (#1976)
- **CVE-2004-1050:** Bofra worm — IE IFRAME exploit served on /reactor (#1979)
- **CVE-2001-0432:** InterScan VirusWall — unauthenticated FtpSave.dll remote configuration (#1980)
- **CVE-2002-1272:** Alcatel OmniSwitch — AOS 5.1.1 Telnet backdoor on TCP 6778 (#1982)
- **dangerous-cgi-scripts:** Known-vulnerable CGI scripts in /cgi-bin (52 CVEs, dangerous_cgis.nasl) (#1981)
- **CVE-2000-1024:** ServletExec 3.0C — unauthenticated UploadServlet (#1986)
- **CVE-2001-0500:** Microsoft IIS — .IDA ISAPI filter (idq.dll) mapped (#1984)
- **CVE-2003-0509:** Cyberstrong eShop — ProductCode SQL injection (#1987)
- **CVE-2004-0413:** Subversion svnserve < 1.0.5 svn:// parser integer overflow (#1985)

## [0.3.0] — 2026-11-26

### Bug fixes

- **expr:** Keep stored-result objects intact across a script step (#393) (#453)
- **bake:** Restore 41 missing closing braces in misc.hcl (#689)
- **engine:** Interpolate http_request method; reject templates in literal step fields
- **mocks:** Jenkins-mock sends X-Jenkins and exposes /cli in vuln mode
- **infra:** Common_docker can test UDP mocks (target_protocol: udp)
- **infra:** Publish test mock ports on 127.0.0.1 only
- **infra:** Rename canon CVE-2018-12049 playbook so task test / test-all find it
- **scan:** Redact encoded credential forms; no secrets in test panics
- **engine:** Redact step errors; single-pass, hex-aware secret masking
- **general:** Reject echoed requests in SMB2 negotiate parse (#699 review)
- **CVE-2015-4107:** Version-gate the Wing FTP authenticated exec check
- **CVE-2015-4107:** Make patched mock differ only by version; login via /admin_loginok.html

### CI/CD

- Parse every infra/bake/*.hcl on pull requests (#690)
- Cancel superseded PR runs and deploy Pages only on release (#691)

### Dependencies

- **deps:** Bump crates, Rust 1.100 image and Pages actions

### Documentation

- Real vulnerability counts, generated; document the new layout
- **feeds:** Correct filter name exclude_categories; empty category regex
- Sync README, Pages and CONTRIBUTING with the current engine and tooling (#707)

### Features

- **engine:** Persistent multi-round-trip TCP socket + CVE-2022-24706 (#467)
- **CVE-2020-17496:** Add detection feed and test infrastructure (#480)
- **CVE-2025-13315:** Add detection feed and test infrastructure (#468)
- **CVE-2024-54767:** Add detection feed and test infrastructure (#469)
- **CVE-2018-1150:** Add detection feed and test infrastructure (#470)
- **CVE-2024-8956:** Add detection feed and test infrastructure (#472)
- **CVE-2021-33044:** Add detection feed and test infrastructure (#473)
- **CVE-2020-8656:** Add detection feed and test infrastructure (#474)
- **CVE-2025-34043:** Add detection feed and test infrastructure (#475)
- **CVE-2024-3721:** Add detection feed and test infrastructure (#476)
- **CVE-2018-19300:** Add detection feed and test infrastructure (#477)
- **CVE-2020-5847:** Add detection feed and test infrastructure (#478)
- **CVE-2021-20837:** Add detection feed and test infrastructure (#479)
- **CVE-2018-1000861:** Add Jenkins Stapler ACL bypass feed + test infra (#466)
- **CVE-2019-7609:** Add Kibana Timelion prototype-pollution RCE feed + test infra (#471)
- **CVE-2023-27351:** Add PaperCut NG/MF auth bypass feed + test infra (#481)
- **CVE-2025-32975:** Add Quest KACE SMA SSO auth bypass feed + test infra (#483)
- **CVE-2026-20230:** Add Cisco Unified CM WebDialer SSRF/RCE feed + test infra (#484)
- **CVE-2022-22963:** Add Spring Cloud Function SpEL RCE feed + test infra (#485)
- **CVE-2023-27482:** Add Home Assistant Supervisor auth bypass feed + test infra (#486)
- **CVE-2019-16662:** Add rConfig unauthenticated RCE feed + test infra (#487)
- **CVE-2026-48282:** Add ColdFusion RDS unauthenticated file write feed + test infra (#488)
- **CVE-2026-34910:** Add UniFi OS unauthenticated RCE chain feed + test infra (#482)
- **CVE-2011-5325:** NUUO NVRmini 2 — unauthenticated endpoint access detection (#592)
- **CVE-2018-11711:** Canon MF210/MF220 printers access bypass (#589)
- **CVE-2009-4883:** PHPRecipeBook <= 2.24 — unauthenticated SQL injection detection (#590)
- **CVE-2013-5743:** Add zabbix httpmon.php SQLi detection feed + test infra (#591)
- **CVE-2015-6522:** Wp-symposium — get_album_item.php SQL injection (#593)
- **clipbucket-multiple-vulns:** Add clipbucket videos.php SQLi detection feed + test infra (#594)
- **CVE-2011-3315:** Add cucm IVRGetAudioFile traversal detection feed + test infra (#595)
- **dolibarr-404-mult-vuln:** Add dolibarr SQL error (style.css.php lang) detection feed + test infra (#596)
- **manageengine-desktop-central-dbqueryexecutor:** Add manageengine Desktop Central DB Query Executor detection feed + test infra (#597)
- **CVE-2017-1000501:** Add awstats config traversal detection feed + test infra (#598)
- **CVE-2014-3828:** Centreon — displayServiceStatus.php SQL injection detection (#599)
- **CVE-2018-11509:** ASUSTOR ADM — unauthenticated RCE via aggrecate_js.cgi (#600)
- **CVE-2010-20109:** Barracuda Networks — view_help.cgi directory traversal (#601)
- **CVE-2012-5874:** Elite Bulletin Board — multiple SQL injection detection (#602)
- **CVE-2017-3549:** Oracle E-Business Suite — IESFOOTPRINT SQL injection detection (#603)
- **simatic-wincc-input-validation:** Siemens SIMATIC WinCC HMI — multiple input validation vulnerabilities (#604)
- **CVE-2013-4789:** Cotonti — 'c' parameter error-based SQL injection (#605)
- **CVE-2013-2248:** Apache Struts — S2-016/S2-017 DefaultActionMapper prefix injection (#606)
- **cups-webui-xss:** Add CUPS < 2.0.3 reflected XSS detection feed + test infra (#607)
- **netgear-readynas-cmd-injection:** NetGear ReadyNAS RAIDiator — FrontView unauthenticated command injection (#608)
- **CVE-2021-44736:** Lexmark Printer Configuration Wipe Vulnerability (#609)
- **CVE-2018-12049:** Canon-lbp6030w — auth bypass (#610)
- **CVE-2017-7588:** Brother — web authorization bypass (#611)
- **CVE-2016-4350:** Solarwinds-srm — SRM multiple SQL injection (#612)
- **CVE-2018-11692:** Canon — printer auth bypass (#613)
- **quantum-scalar-lfi:** Add Quantum Scalar i500 LFI detection feed + test infra (#614)
- **splunk-multiple-vuln:** Splunk 4.x — multiple web vulnerabilities active check (#615)
- **CVE-2016-6553:** Nuuo — NVR default credentials (#616)
- **CVE-2015-0930:** SerVision HVG Default Credentials (#617)
- **CVE-2014-9183:** Add detection feed and test infrastructure (#618)
- **CVE-2001-0320:** Add detection feed and test infrastructure (#619)
- **CVE-2013-1594:** Add detection feed and test infrastructure (#620)
- **CVE-2013-4775:** Add detection feed and test infrastructure (#621)
- **CVE-2013-2741:** Add detection feed and test infrastructure (#623)
- **CVE-2004-1647:** Password Protect SQLi Vulnerability (#624)
- **CVE-2004-1719:** Add detection feed and test infrastructure (#625)
- **CVE-2017-8835:** Add detection feed and test infrastructure (#626)
- **CVE-2016-5817:** Add detection feed and test infrastructure (#627)
- **CVE-2016-6195:** Add detection feed and test infrastructure (#628)
- **CVE-2015-4654:** Joomla! EQ Event Calendar component SQL Injection Vulnerability (#629)
- **CVE-2015-5148:** Add detection feed and test infrastructure (#630)
- **CVE-2015-2825:** WordPress Simple Ads Manager Plugin File Upload Vulnerability (#631)
- **CVE-2015-1471:** Add detection feed and test infrastructure (#632)
- **CVE-2015-7297:** Add detection feed and test infrastructure (#633)
- **CVE-2013-5957:** Civicrm — unauthenticated SQL injection detection (#634)
- **CVE-2014-3437:** Add detection feed and test infrastructure (#635)
- **CVE-2014-4511:** Gitlist RCE Vulnerability (#636)
- **CVE-2014-6446:** WordPress Infusionsoft Gravity Forms Add-on Arbitrary File Upload Vuln (#638)
- **CVE-2009-4892:** WEBJump! — unauthenticated SQL injection detection (#639)
- **CVE-2015-0975:** Opennms — default credentials rtc/rtc login flow (#640)
- **CVE-2013-5014:** Symantec-epm — SEPM XXE & SQL injection (#641)
- **CVE-2009-1024:** Beerwin's PhpLinkAdmin — unauthenticated SQL injection detection (#642)
- **CVE-2014-8295:** Bacula-web — jobid SQL injection feed + test infra (#643)
- **CVE-2009-1277:** Gravity Board X — unauthenticated SQL injection detection (#644)
- **CVE-2009-1033:** DeluxeBB — unauthenticated SQL injection detection (#645)
- **CVE-2012-5357:** Ektron — Ektron CMS < 8.02 SP5 RCE (#646)
- **CVE-2009-4797:** JobHut — unauthenticated SQL injection detection (#647)
- **CVE-2009-1509:** MyioSoft Ajax Portal — unauthenticated SQL injection detection (#648)
- **CVE-2010-0219:** Axis2 — Apache Axis2 default credentials (#649)
- **CVE-2014-4852:** Atomcms — AtomCMS SQLi / file upload (#650)
- **CVE-2013-1965:** Struts — S2-012 Showcase OGNL RCE (#651)
- **CVE-2009-3099:** Tomcat-admin — default admin credentials (#652)
- **CVE-2014-125124:** Kloxo — unauthenticated SQL injection detection (#653)
- **CVE-2014-1206:** Open-web-analytics — password-reset SQLi (#654)
- **CVE-2013-1852:** Leaguemanager — unauthenticated export/SQL injection detection (#655)
- **CVE-2008-6270:** Apoll — admin/login.php SQL injection (#656)
- **CVE-2014-125115:** Pandora — FMS < 5.1 SP1 multiple vulns (#657)
- **CVE-2018-11523:** Nuuo-nvrmini2 — file upload RCE (#658)
- **CVE-2024-50630:** Synology — BeeStation SA-24:21 webapi info disclosure (#659)
- **CVE-2007-6369:** Wordpress — multiple plugins/themes directory traversal / file download (#660)
- **CVE-2014-5097:** ArticleFR CMS — unauthenticated SQL injection detection (#661)
- **CVE-2012-2923:** ELearning Server 4G — unauthenticated SQL injection detection (#662)
- **CVE-2012-5849:** ClipBucket — unauthenticated SQL injection detection (#663)
- **CVE-2021-27850:** Apache Tapestry 5.4.0<5.6.3/5.7.0<5.7.1 — RCE exposure detection (#664)
- **CVE-2012-4282:** Trombinoscope — unauthenticated SQL injection detection (#665)
- **CVE-2017-8860:** Cohu 3960HD cameras — directory listing exposure detection (#666)
- **CVE-2017-3184:** ACTi cameras — factory-default page auth-bypass detection (#667)
- **CVE-2011-5228:** AppRain CMF — unauthenticated SQL injection detection (#668)
- **CVE-2016-5639:** Crestron AirMedia AM-100 — unauthenticated file read detection (#669)
- **CVE-2013-3316:** NETGEAR WNR1000v3 — config request auth-bypass detection (#670)
- **CVE-2010-1918:** EFront — unauthenticated SQL injection detection (#671)
- **CVE-2013-10043:** Astium VoIP PBX ≤2.1 — SQLi login-bypass detection (#672)
- **CVE-2013-0632:** Adobe ColdFusion — admin authentication bypass detection (#673)
- **CVE-2012-5692:** Invision Power Board — PHP code execution exposure detection (#674)
- **CVE-2010-4278:** Pandora FMS ≤3.1 — authentication bypass detection (#675)
- **CVE-2016-6277:** NETGEAR routers — unauthenticated command injection detection (#676)
- **CVE-2015-6007:** Refbase — unauthenticated SQL injection detection (#677)
- **CVE-2021-21816:** D-Link DIR-3040 — unauthenticated syslog disclosure detection (#678)
- **CVE-2020-25078:** D-Link DCS IP cameras — credential disclosure detection (#679)
- **CVE-2015-7765:** ManageEngine OpManager ≤11.6 — default-account detection (#680)
- **CVE-2013-5709:** Siemens Scalance X-200 — config file disclosure detection (#681)
- **CVE-2025-34126:** RIPS Scanner 0.55 — local file inclusion detection (#683)
- **CVE-2012-5687:** TP-LINK TL-WR841N — unauthenticated file read detection (#684)
- **CVE-2018-17786:** D-Link / TOTOLINK ExportSettings.sh — broken access control detection (#685)
- **CVE-2017-8917:** Joomla! <3.7.1 — SQLi login-page fingerprint detection (#686)
- **CVE-2014-4034:** ZeroCMS — unauthenticated SQL injection detection (#687)
- **CVE-2013-6341:** Dokeos — unauthenticated SQL injection detection (#622)
- **CVE-2010-4970:** Wiki Web Help — unauthenticated SQL injection detection (#637)
- **CVE-2013-1627:** Add Advantech Studio NTWebServer traversal detection feed + test infra (#688)
- **scan:** Credentials surface for authenticated scans (#693)
- **CVE-2015-4107:** Add Wing FTP Server admin default account feed + test infrastructure
- **CVE-2015-4107:** Rework Wing FTP feed into faithful authenticated check (#693)
- **general:** SMB2 negotiate probe — signing not required (#354)
- **CVE-2015-4107:** Wing FTP Server ≤4.3.8 — authenticated admin Lua command execution (#701)
- **CVE-2024-21182:** Oracle WebLogic Server T3/IIOP data disclosure — version detection
- **CVE-2026-28318:** Serv-U deflate DoS — FTP banner version check (#702)
- **CVE-2026-48558:** SimpleHelp RMM — OIDC authentication bypass (#703)
- **CVE-2021-31805:** Apache Struts2 S2-062 — forced double OGNL evaluation RCE (#704)
- **beestation-sa-24-23:** Synology BeeStation (BSM) SA-24:23 webapi file disclosure (#705)

### Refactoring

- **feeds:** One directory per product, common http_base include
- **mocks:** Shared Python base image, generated bake file, no dead mocks
- **mocks:** Move advantech-mock (from #688) onto py-mock-base

### Tests

- **CVE-2024-21182:** Add unaffected-version TN host and 14.1.1.0.0 https twin; reject unknown mock mode

## [0.2.1] — 2026-11-23

### CI/CD

- **docker:** Drop cargo-chef, cache dependencies with a stub main.rs (#434)
- Multi-arch :edge via a reusable image workflow shared with the release (#435)
- **image:** Publish OCI metadata so the GHCR package page renders docs (#451)

### Documentation

- Set up GitHub Discussions (category forms + routing) (#436)

### Refactoring

- **loader:** Replace deprecated serde_yaml with serde-saphyr (#449)
- **time:** Replace unmaintained chrono with jiff (#450)

### Security

- **deps:** Fix RUSTSEC-2026-0592 (url), fold in dependabot bumps, document audit exceptions (#446)

## [0.2.0] — 2026-11-21

### Bug fixes

- **pages:** Centre the final call-to-action paragraph (#430)
- **feeds:** Restore the HTTP security-headers check (broken include path) (#432)

### CI/CD

- **release:** Build amd64 and arm64 in parallel on native runners (#424)
- **release:** Fail the release if the tag doesn't match Cargo.toml (#425)

### Documentation

- Overhaul README (TOC, structure) and document new engine actions (#426)
- **pages:** Full-width marketing landing page for the Pages site (#428)
- **pages:** Migrate the whole site to the new design, drop just-the-docs (#429)

### Features

- **docker:** Bundle the detection feeds in the image, overridable by mount (#431)

## [0.1.0] — 2026-11-20

### Bug fixes

- **agent-loop:** Guard resume check against already-completed issues
- **infra:** Fix loop index and evidence serialization in findings detail
- **CVE-2024-0012:** Create panos-ztp-mock for ZTP auth bypass detection
- **infra:** Restart noctis on crash, add health check before each scan
- **oob:** Resolve all OOB callback failures in test suite
- **agents:** Replace --reviewer with --assignee in make-test PR creation
- **ci:** Switch lint/test to ubuntu-latest, apply cargo fmt
- **ci:** Correct yaml-schema binary name (ys) and CLI syntax
- **ci+deps:** Fix audit job permissions, cache binaries, patch vulns
- **feeds:** Add services field to misconfig feeds, fix http_base port
- **ci:** Lowercase GHCR image name to satisfy Docker tag requirements
- **docker:** Eliminate double dep compilation in cargo-chef setup
- **ci:** Add apt-get update before libssh2-1-dev install
- **mocks:** Stop ivanti-epm-mock and roundcube-mock from overwriting sibling CVE detections
- **lint:** Clippy needless_bool in ScanFilters::excludes (Rust 1.100)
- **favicon:** Transparent corners instead of white (#421)

### CI/CD

- Add CI/CD workflows, Dependabot and Dockerfile ssh2 fix
- Update GitHub Actions to latest major versions
- **codeql:** Fail job when findings are detected
- **codeql:** Replace autobuild with explicit cargo build
- **codeql:** Annotate PR diff with findings via workflow commands
- **codeql:** Remove useless cargo build — Rust extractor is build-less
- **codeql:** Suppress known false positives via query-filters config
- Switch Docker cache backend from GHA to registry
- Multi-arch (arm64) release image + document Docker/GHCR usage (#419)

### Documentation

- **agents:** Propagate branch coverage expectations through fill-backlog→make-test
- Add CI, license and Docker image badges to README
- Add CHANGELOG.md generated by git-cliff
- Add SECURITY.md with vulnerability disclosure policy
- Add Code of Conduct, Contributing guide, and PR templates (#417)
- SEO/discoverability — README Why/Use-cases, CITATION.cff, Pages site (#418)

### Features

- **CVE-2023-34362:** Add detection feed and test infrastructure
- **CVE-2024-3400:** Add detection feed and test infrastructure
- **CVE-2023-4966:** Add detection feed and test infrastructure
- **CVE-2023-20198:** Add detection feed and test infrastructure
- **CVE-2024-45519:** Add detection feed and test infrastructure
- **CVE-2023-46604:** Add detection feed and test infrastructure
- **CVE-2024-4040:** Add detection feed and test infrastructure
- **CVE-2022-47966:** Add detection feed and test infrastructure
- **CVE-2023-22515:** Add detection feed and test infrastructure
- **CVE-2021-42013:** Add detection feed and test infrastructure
- **infra:** Replace Ansible image builds with docker buildx bake
- **infra:** REST API testing, playbook auto-discovery, task cleanup
- **infra:** Containerize noctis, parallelize mock builds, update docs
- **docker:** Switch noctis image to Alpine musl + scratch runtime
- **CVE-2024-38856:** Add Apache OFBiz detection feed and test infrastructure
- **CVE-2023-26360:** Add Adobe ColdFusion file read detection feed and test infrastructure
- **CVE-2024-29824:** Add Ivanti EPM SOAP SQLi detection feed and test infrastructure
- **CVE-2024-28986:** SolarWinds WHD — version-based Java deserialization detection
- **CVE-2024-5217:** Add ServiceNow Jelly file read via SecurelyAccess detection
- **CVE-2024-4879:** Add ServiceNow Jelly SSTI pre-auth RCE detection
- **CVE-2025-49113:** Add Roundcube Webmail deserialization RCE version detection
- **CVE-2026-34197:** Add Apache ActiveMQ Jolokia unauthenticated RCE detection
- **CVE-2026-3055:** Add Citrix NetScaler SAML IDP memory overread detection
- **CVE-2026-1603:** Add Ivanti EPM auth bypass via logintype=64 detection
- **CVE-2026-0257:** Add PAN-OS GlobalProtect auth bypass detection
- **CVE-2026-21643:** Add FortiClientEMS time-based SQLi via Site header detection
- **CVE-2026-41940:** Add cPanel WHM CRLF session injection detection
- **CVE-2025-54068:** Add Laravel Livewire v3 deserialization RCE detection
- **CVE-2026-10520:** Ivanti Sentry MICS API — unauthenticated OS command injection
- **CVE-2024-27199:** JetBrains TeamCity — path traversal auth bypass detection
- **CVE-2024-55956:** Cleo Harmony — VSYNC identity probe + OOB Autorun RCE
- **CVE-2023-2868:** Barracuda ESG — firmware version detection for TAR RCE
- **CVE-2025-31324:** Add SAP NetWeaver Visual Composer file upload RCE detection
- **CVE-2023-50164:** Add detection feed and test infrastructure
- **CVE-2019-0708:** Add detection feed and test infrastructure
- **CVE-2021-26084:** Add detection feed and test infrastructure
- **CVE-2024-6670:** Add detection feed and test infrastructure
- **CVE-2021-26086:** Add detection feed and test infrastructure
- **CVE-2024-40711:** Add detection feed and test infrastructure
- **CVE-2024-53704:** Add SonicWall SSL VPN session hijacking detection
- **CVE-2024-4885:** Add Progress WhatsUp Gold SSRF detection via SOAP OOB callback
- **CVE-2024-28995:** Add SolarWinds Serv-U directory traversal file read detection
- **CVE-2024-1212:** Add Progress Kemp LoadMaster OS command injection detection
- **CVE-2023-43770:** Add detection feed and test infrastructure
- **CVE-2025-31161:** Add detection feed and test infrastructure
- **CVE-2025-3248:** Add detection feed and test infrastructure
- **CVE-2024-27348:** Add Apache HugeGraph-Server Gremlin API RCE detection
- **CVE-2024-41713:** Add detection feed and test infrastructure
- **CVE-2025-0282:** Add detection feed and test infrastructure
- **CVE-2024-56145:** Add detection feed and test infrastructure
- **CVE-2025-34028:** Add Commvault Command Center pre-auth SSRF detection
- **CVE-2024-11680:** ProjectSend CSRF bypass via unauthenticated options.php POST
- **CVE-2024-48248:** NAKIVO Backup & Replication arbitrary file read detection
- **CVE-2024-7593:** Add Ivanti vTM auth bypass detection feed and test infrastructure
- **CVE-2026-23760:** Add detection feed and test infrastructure
- **CVE-2024-50603:** Add detection feed and test infrastructure
- **CVE-2024-9465:** Add detection feed and test infrastructure
- **CVE-2021-41277:** Add detection feed and test infrastructure
- **CVE-2024-20439:** Add detection feed and test infrastructure
- **CVE-2024-28987:** Add SolarWinds WHD hardcoded credential detection
- **CVE-2024-38475:** Add SonicWall SMA100 mod_rewrite bypass detection
- **CVE-2024-57727:** Add SimpleHelp path traversal detection
- **CVE-2024-34102:** Add Magento CosmicSting XXE/SSRF detection
- **CVE-2025-26399:** Add SolarWinds WHD AjaxProxy deserialization detection
- **CVE-2025-32433:** Add Erlang/OTP SSH version fingerprint detection
- **CVE-2023-47218:** Add QNAP QTS unauthenticated command injection detection
- **CVE-2025-23006:** Add SonicWall SMA1000 AMC version fingerprint detection
- **CVE-2019-9621:** Add Zimbra ZCS Autodiscover XXE LFI detection feed and test infrastructure
- **CVE-2021-22175:** Add GitLab CI Lint SSRF OOB detection feed and test infrastructure
- **CVE-2026-20253:** Add Splunk PostgreSQL sidecar pre-auth detection feed and test infrastructure
- **CVE-2025-61757:** Add Oracle Identity Manager auth bypass detection feed and test infrastructure
- **CVE-2026-35273:** Add Oracle PeopleSoft SSRF OOB detection feed and test infrastructure
- **CVE-2025-2747:** Add Kentico Xperience SOAP staging auth bypass detection
- **CVE-2024-5910:** Add Palo Alto Expedition unauthenticated admin reset detection
- **CVE-2025-25257:** Add Fortinet FortiWeb SQL injection via Bearer header detection
- **CVE-2021-20123:** Add DrayTek VigorConnect unauthenticated LFI detection
- **CVE-2024-32113:** Add Apache OFBiz Groovy RCE via ProgramExport path traversal
- **CVE-2025-34026:** Add Versa Concerto actuator auth bypass detection
- **CVE-2024-58136:** Add Yii2 PHP Framework RCE via __class deserialization detection
- **CVE-2024-51567:** Add CyberPanel pre-auth OS command injection detection
- **CVE-2025-4427:** Add Ivanti EPMM SSTI RCE detection (auth bypass + code injection)
- **CVE-2024-45195:** Add Apache OFBiz xmldsdump direct request RCE detection
- **CVE-2025-24893:** Add XWiki SolrSearch Groovy RCE detection
- **CVE-2025-0108:** Add PAN-OS management interface auth bypass detection
- **CVE-2022-43769:** Add Pentaho BA Server SpEL injection detection
- **CVE-2023-35082:** Ivanti EPMM unauthenticated admin API access
- **CVE-2023-23752:** Joomla! unauthenticated REST API config credential disclosure
- **CVE-2023-43208:** Mirth Connect pre-auth deserialization RCE + OOB
- **CVE-2025-52691:** SmarterMail unauthenticated file upload path traversal
- **CVE-2022-43939:** Pentaho BA Server auth bypass via non-canonical URL
- **CVE-2024-7399:** Samsung MagicINFO 9 path traversal file write RCE
- **CVE-2024-12356:** Add BeyondTrust PRA/RS command injection RCE detection
- **CVE-2025-68613:** Add n8n expression injection RCE version fingerprint detection
- **CVE-2025-20281:** Add Cisco ISE unauthenticated Java deserialization RCE detection
- **CVE-2025-48703:** Add CWP Control Web Panel unauthenticated RCE detection
- **CVE-2025-5777:** Add Citrix NetScaler CitrixBleed 2 memory disclosure detection
- **CVE-2025-30406:** Add Gladinet CentreStack machineKey deserialization detection
- **automation:** Add CVE backlog + PR review pipeline (Phases 0-3)
- **CVE-2019-15107:** Add Webmin password_change.cgi RCE feed + mock
- **CVE-2019-15107:** Add Webmin password_change.cgi RCE feed + mock
- **engine:** String/regex/byte builtins for feed expressions
- **engine:** Ssh_exec action — credential check + command output
- **engine:** Snmp_get action (v2c) via the csnmp crate
- **engine:** Tcp_dialogue action — line protocols (FTP/SMTP/Telnet/POP3/IMAP)
- **engine:** Tcp_syn action — raw SYN half-open port probe (pnet)
- **engine:** Udp_probe action — generic UDP request/response
- **engine:** Crypto/encoding builtins (hashes, HMAC, base64)
- **ftp-anonymous:** Anonymous-FTP check via tcp_dialogue + schema fix
- **smtp-open-relay:** SMTP open-relay check via tcp_dialogue
- **snmp-default-community:** SNMP default-community check + fix IPv4 bind
- **memcached-udp-exposed:** Memcached UDP exposure check via udp_probe
- **ssh-default-credentials:** SSH default-creds check via ssh_exec
- **redis-unauthenticated:** Redis unauth-access check via tcp_dialogue
- **dns-open-resolver:** Open recursive DNS resolver check via udp_probe
- **ntp-monlist:** NTP monlist amplification check (CVE-2013-5211) via udp_probe
- **feeds:** Detect unauthenticated Elasticsearch exposure
- **feeds:** Flag exposed cleartext Telnet service
- **feeds:** Flag POP3/IMAP cleartext authentication
- **engine+feeds:** Binary tcp_dialogue probe + MongoDB unauth check
- **engine:** Misc builtins — sleep step, rand_*, pack/unpack
- **feeds:** Flag VNC servers with no authentication
- **feeds:** Flag LDAP anonymous bind
- **feeds:** Flag SMBv1 enabled (legacy protocol exposed)
- **feeds:** Flag rsync anonymous module listing
- **feeds:** Flag ZooKeeper 4lw admin commands exposed
- **feeds:** Flag Memcached exposed over TCP without auth
- **feeds:** Flag finger service user disclosure
- **feeds:** Flag PostgreSQL passwordless (trust) access
- **feeds:** Flag MQTT brokers accepting anonymous connections
- **feeds:** Flag CouchDB admin-party (unauthenticated)
- **feeds:** Flag etcd exposed without authentication
- **feeds:** Flag Docker Engine API exposed without auth
- **feeds:** Flag Kubernetes API anonymous access
- **feeds:** Flag Cassandra CQL accessible without auth
- **feeds:** Flag open X11 display (no authentication)
- **feeds:** Flag Jenkins anonymous read access
- **feeds:** Flag Prometheus exposed without authentication
- **feeds:** Flag Apache Spark master exposed without auth
- **feeds:** Flag Jupyter with authentication disabled
- **feeds:** Flag Hadoop YARN ResourceManager exposed without auth
- **feeds:** Flag Consul HTTP API exposed without ACLs

### Refactoring

- **infra:** Replace docker buildx bake with podman build
- **tests:** Model vulnerabilities as 0..N CVEs, organize by vendor, add integrity tooling

### Tests

- **infra:** Assert CVE ID, confidence, and QoD per detection branch
- **infra:** Add OOB test hosts for all wait_oob feeds, fix expected_qod


