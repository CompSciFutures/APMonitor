# Physical Security & Relevance to the 12 Pillars of Information Security

<a href="https://github.com/CompSciFutures/APMonitor/">APMonitor</a> is useful for implementing the second &amp; third pillars (Availability &amp; System Integrity)
from the 12 Pillars of Information Security (see <a href="https://doi.org/10.13140/RG.2.2.12609.84321">ResearchGate mini-paper DOI: 10.13140/RG.2.2.12609.84321</a>), for Necessary, Sufficient & Complete Security. 
This document addresses the first pillar - Physical Security. I like to refer to this as "Physical Cyber Security" (as opposed to Digital Cyber Security).

<img src="images/The-Pillars-of-Information-Security.png" width="500" />

Also be mindful of the Attack Surface Kill-Switch Riddle:

![The-attack-surface-kill-switch-riddle.png](images/The-attack-surface-kill-switch-riddle.png)

To address this riddle, you should try to configure your machines & devices so that even if they are shutdown or halted in some way,
the Ethernet MAC address can still be read at Layer 2 so you can still receive alerts like this:

<img src="images/port-change-notification.png" width="500" />

NB. Be careful that your definition of "Kill Switched" is well defined and tested before the need to make use of it comes time.
E.g., downing a port never works long term, it's merely advisory and something one does as they walk across the floor to unplug the cable from a switch.
Or is it, if you have this? YMMV.

See DOI [10.13140/RG.2.2.12609.84321](https://doi.org/10.13140/RG.2.2.12609.84321) and associated [LinkedIn post](https://www.linkedin.com/feed/update/urn:li:activity:7331490410197905409/) for more information on the Pillars of Information Security. It borrows from a piece of work I did back when #PARC needed me to work on #BookMasters in the digital era.

# Recommended configurations for addressing the first pillar: Physical Security

Using `APMonitor.py` to address Availability & System Integrity can help with maintaining Physical Security. Here are some tips from the trenches on keeping server equipment secure. I like to call this "Physical Cyber Defence".

## Removing SIM Cards from Inner Range T4000 remote monitored alarm devices

Inner Range has become a dominating force in access control and alarm systems in IDCs, offices and high-end homes around the western world in recent times. 
What installers don't tell you is that they are full of vendor backdoors. The best way to address this is to remove it's access to your monitoring station via 3G/4G via The Internets entirely and put it into your LAN so it goes through normal governance, risk and compliance as per all other devices.

NB: Know this: in addition to vendor backdoors, every remote monitored alarm is a reverse shell. That's just how it is.

Steps to securing your T4000 and Inner Range devices from Vendor Backdoors:

1. Block all communications with Inner Range directly fromm your IOT network:

    You do not want your T4000, Inception or Integriti devices communicating with the <a href="https://www.skytunnel.com.au/info">default IPs associated with Inner Range which are published here</a>. 
    These servers act as a reverse shell and are the primary source of <a href="https://x.com/search?q=VendorBackdoors&src=typed_query">Vendor Backdoor</a> access to your security computer.

    This list is not always available so the last known list of SkyTunnel servers are: 
    1. 20.188.210.209
    2. 23.101.229.107
    3. 52.189.230.114
    4. 137.116.114.112

    A backup of the page is available via <a href="https://web.archive.org/web/20251112025012/https://www.skytunnel.com.au/info">WayBack Machine</a>


2. Remove the SIMs from your T4000 so all traffic routes through your availability monitored network:

    A boxed T4000 unit:

    <img src="images/T4000-boxed.jpeg" width="500" />

    A T4000 unit with it's SIMs removed:

    <img src="images/T4000-sim-strated.jpeg" width="500" />

    This will stop it talking to home base with reverse shells and vendor backdoors.


3. Plugin the GigE adapter from your IOT network to the T4000 (grey cable in picture above).

NB: Removing the SIMs breaks the circuit that allows the device to communicate wirelesley.

NNB: This is a valid enterprise grade T4000 configuration.

## Using Chinese made pin entry locks with protective covers

All locks can be picked, and all high security registered key systems can have additional keys cut by the police
or anyone persuasive enough (read: vendor backdoors & gun/$$$ respectively) to get a locksmith to make spare key.
I've seen it happen to server rooms several times over the years.

> [!BACKDOOR WARNING]
> **Chinese pin locks have backdoors**<br/>
> This solution is only good for 3 months, as scanning can be used to find a backdoor in them.
> To overcome this problem, constantly upgrade/update your pin lock with the latest digital lock that is going around on eBay.
> If you have a door that is not custom and can easily be replaced each time you need to make a new cutout for a lock, this is a viable option for you.
> If not see the next section on "International Regulated Industry Locks"


To get around the problem, we combine normal physical locks with <a href="https://www.ebay.com/sch/159907/i.html?_nkw=electronic+pin+door+lock&_salic=45&LH_LocatedIn=1&mkcid=1&mkrid=711-53200-19255-0&siteid=0&campid=5339147142&customid=&toolid=10001&mkevt=1">Chinese made electronic pin locks from eBay</a>,
but they all suffer the same issue of being circumventable using a credit card or knife, as this video demonstrates how easy it is:

<img src="physical-security/IMG_0944.gif" width="500" height="888" /><br /><br />

To address the problem, we get a metal fab to manufacture a protective plate to cover the lock so it can't be so easily circumvented:

<img src="physical-security/striker-plate-cover.jpeg" width="500" />

Here is the same video for a lock with a plate installed - can't open it now:

<img src="physical-security/IMG_4424.gif" width="500" height="888" /><br /><br />

And here are the basic plans to get a metal fab to create a Protective Striker Cover Plate for you: 

[![PDF preview](physical-security/Striker-Plate-Cover-CAD-design.png)](physical-security/Striker-Plate-Cover-CAD-design.pdf)

For maximum security, try to customize the lip that covers the front of the door to be as wide as possible without 
bumping into the actual lock (marked as 35.0 and 19.3 in the CAD diagram).

You want to prevent the possibility of someone getting anything under the plate itself by butressing the plate up against
the lock as much as is practically possible. My first few attempts at this were unsuccsesful before working out this is
the trick that really does make this solution work.

If I encounter a failure again, I'm going to do a round cutout in the plate for the doorknob itself. Do let me know how you go with this solution. 

## Tamper sealing doors

A highly effective but very difficult security measure is to tamper seal your entry door and to lock down all other ingress & egress points.

Before using this technique, make sure all other access points other than the one door are closed and LOCKED from the inside such that one can't exit (or enter) without unlocking a lock. This ensures that any intruders or evil maids accessing the building can't get out without leaving one egress point unlocked (important information to know!)

Here is a a tamper seal (take a photo of the serial number before fully fitting) being fitted to a door:

<img src="physical-security/tamper-seal-1.jpeg" width="500"><br /><br />

This is a seal fitted on a door with the plastic tab broken off to detect duplicates (take another two photos of the seal in this state):

<img src="physical-security/tamper-seal-2.jpeg" width="500"><br /><br />

To make this work you will need to drill a hole in your door frame so you can:
- thread the seal around your inside door handle, then
- through the door frame and the striker plate, before
- closing the door and sealing on the outside door handle side.

Here is an illustration of the hole you need to drill:

<img src="physical-security/tamper-seal-illustration.jpeg" width="500"><br/><br/>

With this technique, once your entrance door is sealed, you can rest assured you will know for sure if anyone has been inside while you are away. This is important because CCTV and Remote Monitored Alarms now have vendor backdoors.

Tamper seals are available from <a href="https://www.tamperevident.com.au/">Tamper Evident</a>.

## International Regulated Industry Locks & using registered key systems

If you are in a situation where the possibility of police, organised crime, locksmiths and alarm installers being in-cahoots is a real possibility, then registered key systems such as 
<a href="https://www.evva.com/int-en/">EVVA</a>, 
<a href="https://en.wikipedia.org/wiki/BiLock">BILOCK</a>, 
<a href="https://www.abloy.com/global/en-sg/our-products/abloy-key-systems">Abloy</a>, 
<a href="https://www.dormakaba.com/au-en/offering/products/mechanical-key-systems">DormaKaba</a> or 
SecurityEdge (new kids in town - unreviewed/properly field tested as yet)
require a carefully orchestrated "special installation" I refer to as "International Regulated Industry Locks".

First brief an INTERNATIONAL or inter-state key manufacturer (depending on your risk preferences). This is what a brief for international locksmith key manufacturer looks like:

<img src="physical-security/brief-for-locksmith-manufacturer.png" width="500"><br/><br/>

Include photos of front, back and side views of each lock to be converted.

Next, take delivery of the locks & keys (conformant to the chosen registered key system), then contact a local corporate locksmith to install the internationally procured locks. This is what a brief for a local locksmith installer looks like:

<img src="physical-security/brief-for-locksmith-installer.png" width="500"><br/><br/>

Once installed, local locksmiths can't compromise your security with a simple greasing of palms in return for cutting a separate additional key you didn't authorise.

## Using a span port + tcpdump to analyse IOT traffic for security devices

Sometimes we just want to know what a device or an IOT network is communicating with on The Internets. Here is how it's done.
First you need to slurp up some packets using tcpdump + spans, then analyse it using tshark and sed/awk/grep, as follows.

Steps to monitor TCP/IP connectivity by a device:

1. Setup your IOT switch so that all traffic over the uplink port is spanned onto a secondary port (all managed switches do this - look at the manual on how to setup a span).

    NB: `APMonitor.py` may take this input as a live feed in future, so get used to working with spans and taps.

    Label your SPAN port correctly as "PROMISC" so you don't use it as a normal port then leave it setup, eg:<br /><br />

    <img src="physical-security/Promisc-Port-eg1.jpeg" width="550" /><br /><br />

    <img src="physical-security/Promisc-Port-eg2.jpeg" width="550" /><br />


2. Plug a linux box into the span port and dump the traffic on the port using `tcpdump` into daily `.pcap` files:

    ```
    apt install tcpdump wireshark tshark
    tcpdump -i eno1 \
        -nn -e -v -t --print --immediate-mode -l \
        -G 86400 -Z ap -w %Y%m%d-%H%M%S-eno1.pcap -W 90 -C 10240
    ```

3. Run this script over the `.pcap` files:

    ```
    ls *.pcap | \
    xargs -I {} tshark -r {} -d tcp.port==40844,http -d tcp.port==40844,tls -Y '(eth.addr==00:11:b9:06:93:fe or eth.addr==00:11:b9:09:04:ff) and (ip or ipv6)' -T fields -e eth.src -e eth.dst -e ip.version -e ip.proto -e ip.src -e ip.dst -e tcp.srcport -e tcp.dstport -e udp.srcport -e udp.dstport -e http.host -e tls.handshake.extensions_server_name > /tmp/tshark_output.txt
    
    awk -F'\t' '
    # Pass 1: Build lookup table
    NR==FNR {
        ip = ($1 == "00:11:b9:06:93:fe" || $1 == "00:11:b9:09:04:ff") ? $6 : $5;
        http_host = $11;
        tls_sni = $12;
        if ((http_host || tls_sni) && !app_hosts[ip]) {
            app_hosts[ip] = http_host ? http_host : tls_sni;
            print "added: " ip " = " app_hosts[ip] > "/dev/stderr";
        }
        next;
    }
    # Pass 2: Use lookup table
    {
        mac = ($1 == "00:11:b9:06:93:fe" || $1 == "00:11:b9:09:04:ff") ? $1 : $2;
        ip = ($1 == "00:11:b9:06:93:fe" || $1 == "00:11:b9:09:04:ff") ? $6 : $5;
        proto = ($4 == "6") ? "tcp" : ($4 == "17") ? "udp" : $4;
        src_port = $7 ? $7 : $9;
        dst_port = $8 ? $8 : $10;
        remote_port = ($1 == "00:11:b9:06:93:fe" || $1 == "00:11:b9:09:04:ff") ? dst_port : src_port;
        app_host = (app_hosts[ip] ? app_hosts[ip] : "-");
        if (remote_port) print mac "\t" ip "\t" remote_port "/" proto "\t" app_host;
    }
    ' /tmp/tshark_output.txt /tmp/tshark_output.txt | \
    sort | uniq -c | \
    awk '{print $1 "\t" $2 "\t" $3 "\t" $4 "\t" $5}' | \
    while IFS=$'\t' read count mac ip port_proto app_host; do
        hostname=$(host $ip 2>/dev/null | awk '{print $NF}' | sed 's/\.$//')
        port=$(echo $port_proto | cut -d/ -f1)
        proto=$(echo $port_proto | cut -d/ -f2)
        service=$(getent services "$port/$proto" 2>/dev/null | awk '{print $1}')
        echo "$count $mac $ip $port_proto ${service:-unknown} $app_host $hostname"
    done && rm /tmp/tshark_output.txt
    ```
   
    Which for a T4000 should generate output such as the following:

    ```
    added: 142.251.2.109 = smtp.gmail.com
    added: 74.125.137.108 = smtp.gmail.com
    added: 74.125.137.109 = smtp.gmail.com
    added: 142.251.2.108 = smtp.gmail.com
    added: 142.250.101.108 = smtp.gmail.com
    added: 142.250.141.108 = smtp.gmail.com
    added: 142.250.141.109 = smtp.gmail.com
    added: 142.250.101.109 = smtp.gmail.com
    added: 212.227.81.55 = ipv4.connman.net
    added: 172.67.221.214 = irmsg.vizdynamics.com
    added: 104.21.67.116 = irmsg.vizdynamics.com
    201 00:11:b9:06:93:fe 137.116.114.112 40844/tcp unknown - 3(NXDOMAIN)
    16 00:11:b9:06:93:fe 192.168.68.1 67/udp bootps - 3(NXDOMAIN)
    5382 00:11:b9:06:93:fe 23.101.229.107 40844/tcp unknown - 3(NXDOMAIN)
    11 00:11:b9:06:93:fe 255.255.255.255 67/udp bootps - 3(NXDOMAIN)
    2 00:11:b9:06:93:fe 9.9.9.9 53/udp domain - dns9.quad9.net
    12 00:11:b9:09:04:ff 104.21.67.116 443/tcp https irmsg.vizdynamics.com 3(NXDOMAIN)
    16 00:11:b9:09:04:ff 115.70.68.136 123/udp ntp - 115-70-68-136.ip4.exetel.com.au
    12 00:11:b9:09:04:ff 119.18.6.37 123/udp ntp - smtp.juneks.com.au
    31 00:11:b9:09:04:ff 129.250.35.251 123/udp ntp - y.ns.gin.ntt.net
    3 00:11:b9:09:04:ff 129.250.35.251,192.168.68.204 40756/1,17 unknown - 3(NXDOMAIN)
    18 00:11:b9:09:04:ff 13.55.50.68 123/udp ntp - ec2-13-55-50-68.ap-southeast-2.compute.amazonaws.com
    46700 00:11:b9:09:04:ff 137.116.114.112 40844/tcp unknown - 3(NXDOMAIN)
    34 00:11:b9:09:04:ff 139.180.160.82 123/udp ntp - syd.clearnet.pw
    6 00:11:b9:09:04:ff 139.99.135.247 123/udp ntp - vps-b7eaeed7.vps.ovh.ca
    76 00:11:b9:09:04:ff 142.250.101.108 587/tcp submission smtp.gmail.com dz-in-f108.1e100.net
    230 00:11:b9:09:04:ff 142.250.101.109 587/tcp submission smtp.gmail.com dz-in-f109.1e100.net
    2065 00:11:b9:09:04:ff 142.250.141.108 587/tcp submission smtp.gmail.com dd-in-f108.1e100.net
    1500 00:11:b9:09:04:ff 142.250.141.109 587/tcp submission smtp.gmail.com dd-in-f109.1e100.net
    380 00:11:b9:09:04:ff 142.251.2.108 587/tcp submission smtp.gmail.com dl-in-f108.1e100.net
    1600 00:11:b9:09:04:ff 142.251.2.109 587/tcp submission smtp.gmail.com dl-in-f109.1e100.net
    15719 00:11:b9:09:04:ff 149.112.112.112 53/udp domain - dns.quad9.net
    54 00:11:b9:09:04:ff 150.107.75.115 123/udp ntp - time.pickworth.net
    16 00:11:b9:09:04:ff 159.196.178.7 123/udp ntp - 3(NXDOMAIN)
    37 00:11:b9:09:04:ff 159.196.3.239 123/udp ntp - 159-196-3-239.9fc403.mel.nbn.aussiebb.net
    16 00:11:b9:09:04:ff 159.196.45.149 123/udp ntp - record
    20 00:11:b9:09:04:ff 162.159.200.1 123/udp ntp - time.cloudflare.com
    24 00:11:b9:09:04:ff 162.159.200.123 123/udp ntp - time.cloudflare.com
    32 00:11:b9:09:04:ff 167.179.162.50 123/udp ntp - 167-179-162-50.a7b3a2.bne.nbn.aussiebb.net
    16 00:11:b9:09:04:ff 172.105.179.71 123/udp ntp - 172-105-179-71.ip.linodeusercontent.com
    100218 00:11:b9:09:04:ff 172.67.221.214 443/tcp https irmsg.vizdynamics.com 3(NXDOMAIN)
    20826 00:11:b9:09:04:ff 172.67.221.214 80/tcp http irmsg.vizdynamics.com 3(NXDOMAIN)
    6 00:11:b9:09:04:ff 180.150.8.191 123/udp ntp - bitburger.simonrumble.com
    11 00:11:b9:09:04:ff 192.168.68.1 123/udp ntp - 3(NXDOMAIN)
    1 00:11:b9:09:04:ff 192.168.68.1,192.168.68.203 34051/1,17 unknown - 3(NXDOMAIN)
    1 00:11:b9:09:04:ff 192.168.68.1,192.168.68.203 35951/1,17 unknown - 3(NXDOMAIN)
    1 00:11:b9:09:04:ff 192.168.68.1,192.168.68.203 36204/1,17 unknown - 3(NXDOMAIN)
    1 00:11:b9:09:04:ff 192.168.68.1,192.168.68.203 38036/1,17 unknown - 3(NXDOMAIN)
    1 00:11:b9:09:04:ff 192.168.68.1,192.168.68.203 40942/1,17 unknown - 3(NXDOMAIN)
    1 00:11:b9:09:04:ff 192.168.68.1,192.168.68.203 44065/1,17 unknown - 3(NXDOMAIN)
    1 00:11:b9:09:04:ff 192.168.68.1,192.168.68.203 48603/1,17 unknown - 3(NXDOMAIN)
    1 00:11:b9:09:04:ff 192.168.68.1,192.168.68.203 55896/1,17 unknown - 3(NXDOMAIN)
    1 00:11:b9:09:04:ff 192.168.68.1,192.168.68.204 42573/1,17 unknown - 3(NXDOMAIN)
    1 00:11:b9:09:04:ff 192.168.68.1,192.168.68.204 52984/1,17 unknown - 3(NXDOMAIN)
    1 00:11:b9:09:04:ff 192.168.68.1,192.168.68.204 57294/1,17 unknown - 3(NXDOMAIN)
    31 00:11:b9:09:04:ff 192.168.68.1 67/udp bootps - 3(NXDOMAIN)
    6 00:11:b9:09:04:ff 194.195.249.28 123/udp ntp - ap-southeast-2.clearnet.pw
    50 00:11:b9:09:04:ff 203.12.5.225 123/udp ntp - my.blockbluemedia.com
    24 00:11:b9:09:04:ff 203.14.0.250 123/udp ntp - tic.ntp.telstra.net
    50 00:11:b9:09:04:ff 212.227.81.55 80/tcp http ipv4.connman.net ipv4.connman.net
    48 00:11:b9:09:04:ff 220.158.215.20 123/udp ntp - 220-158-215-20.broadband.telesmart.co.nz
    99 00:11:b9:09:04:ff 224.0.0.251 5353/udp mdns - mdns.mcast.net
    6187 00:11:b9:09:04:ff 23.101.229.107 40844/tcp unknown - 3(NXDOMAIN)
    1 00:11:b9:09:04:ff 239.255.255.250 1902/udp unknown - 3(NXDOMAIN)
    38 00:11:b9:09:04:ff 255.255.255.255 67/udp bootps - 3(NXDOMAIN)
    48 00:11:b9:09:04:ff 27.124.125.250 123/udp ntp - ntp1.ds.network
    6 00:11:b9:09:04:ff 45.124.53.221 123/udp ntp - ns1.adelaidewebsites.com.au
    8 00:11:b9:09:04:ff 67.219.100.202 123/udp ntp - mel.clearnet.pw
    494 00:11:b9:09:04:ff 74.125.137.108 587/tcp submission smtp.gmail.com dy-in-f108.1e100.net
    643 00:11:b9:09:04:ff 74.125.137.109 587/tcp submission smtp.gmail.com dy-in-f109.1e100.net
    70 00:11:b9:09:04:ff 82.165.8.211 80/tcp http - 3(NXDOMAIN)
    15739 00:11:b9:09:04:ff 9.9.9.9 53/udp domain - dns9.quad9.net
    ```

5. Inspect the list and go through each host/protocol and build a whitelist of what you want to allow.


## Recommended tools for finding rogue cabling, RF and bugs

We use these - the "<a href="https://www.fluke.com/en-au/product/network-cable-testers/copper/pro3000kit">Fluke Networks Pro3000(TM) Tone Generator and Probe Kit</a>", aka a 'Krone Fluke' not to be confused with a Telco DC 'Butt Phone':

<img src="physical-security/Fluke-Pro3000.jpeg" width="550" />

You will probably also want to pickup an inline GigE-to-GigE Female-to-Female inline Cat5/Cat6 coupler, for example the <a href="https://www.startech.com/en-eu/cables/in-cat6a-coupler-s1">IN-CAT6A-COUPLER-S1</a> from StarTech. BlackBox should have something similar.

You do need a Network Engineer to train you how to use one of these, but basically:

```
BEEPING TONE:    You are close
WHIRRING SOUND:  That's 50/60hz AC or DC/microwave energy/electricity
CLICKING:        That's data
```

Here is a <a href="https://x.com/CompSciFutures/status/2035128367704596572?s=20">demo of it in action</a> - see if you can spot the CLICKING from the WHIRRING. Make a map of your environment early, like an Electricial Engineer would do wiring architecture diagrams submittable to council for building approval, then compare your environment to the architecture diagrams often (but not frequently).

NB. USB-C/Firewire does not belong in data centers, because it hasn't been treated for Tempest, and HDMI does not belong in Tier-1 data centers, because of HDMI-ARC/CEC.


## Recommended PIR Sensors that are for Computer Science to use

There are only two PIR sensors on the market that have anywhere near the level of controls and quality
that could be used in a computer science based environment when we have things like Physical Security requirements
that need to be compliant with the needs of Regulated Industry and Tier-1 environents that have significant
problems being constantly targeted by State Actors.

You have two options:

- An array of zero-config ceiling mounted <a href="https://www.manualslib.com/products/Paradox-Paradome-Dg467-9092336.html">Paradox DG467 360' PIR</a> sensors ([Paradox-DG467-Manual.pdf](physical-security/Paradox-DG467-Manual.pdf)).
- Carefully tuned sensor fused <a href="https://www.manualslib.com/manual/1444971/Paradox-Nv75mw.html">Paradox NV75MW room corner PIR</a> sensors ([Paradox-NV75MW-Manual.pdf](physical-security/Paradox-NV75MW-Manual.pdf)).

Keeping these on the market are a constant source of problems. You may have to order 100 or 1000 units
to get the ones you want and know they are authentic. Talk directly to <a href="https://www.paradox.com/web/contact-us/">the manufacturer</a>
if you have problems.

All the other sensors aren't suitably equipped with tamper detection/resistance, and are easily 
crept past by any Security Alarm Installer worth more than 2c. It's quite extrordinary getting a demo
from a Security Installer that can dance and shuffle through an array of normal PIR sensors and not let
one off - they do it on site quite regularly when setting up systems as it's easier than pressing
buttons on a control pad that might be several rooms away.

When getting sensors installed for computer science / electrical engineering based environments:

- Understand that all security equipment that is electronic falls under IEEE, in which we are significantly more 
    senior at a global level than any technician or state based police laws prohibiting our access to their end
    user documentation or installation thereof.
    We build the fabs and train the engineers that design and manufacture their equipment.

- Always take posession of the instruction manuals for all the equipment from the installers that come with the equipment.

- Always leave the PIR lights ON. That way we can constantly check they are working ourselves when we are
    passing through the environments that we are responsible for or manage.

- Learn to do regular Walk Tests using both visual inspection of the PIR lights, and with a laptop in hand. This is not
  always easy, as we like to keep Security Computer off all networks if possible. Just use the lights most times.
  If police or governments get the chance, they will de-tune a sensor we've setup - always. I've seen it before, lots. 

- Our industry associations are <a href="https://www.ieee.org/">IEEE</a> and <a href="https://acm.org/">ACM</a>:
    make sure your local state police and the security installer's industry
    association is registered a member of both as an "individual organisation". As a collective unit they
    represent collectively no more than a single member, so we have somewhere to complain to when things 
    are being made difficult or shenanigans are afoot with backdoors and system tampering/interference.

- Come to terms with this: our networks, computers, their code and our surveillance are a target by these
    state actors to put in backdoors anywhere and all over the world. Make sure they are always suitably
    supervised when installers or police are onsite around any of our computers, data centers or
    networking equipment.

- We are global and permanent in scale - they are hyperlocal and usually temporary. The systems we build may last
    many decades; they will probably be out of a job next week or when the next election happens. Do not put
    too much trust or faith that local government or police will do the right thing or maintain a consistent
    performance level that is in accordance with our Industry Association rules and code of conduct.
  
    - CS: ACM's are <a href="https://www.acm.org/about-acm/acm-policies-and-procedures">available here</a>.

    - EE: IEEE are a bit bigger, but <a href="https://www.ieee.org/content/dam/ieee-org/ieee/web/org/about/corporate/ieee-policies.pdf">start here</a> if you want the detail.

- These people are not considered a "User" of our systems, so do not let them interact directly with them or
    you may invalidate their engineering.

- Be wary of security advice given to us by governments and police - assume some possibility they are usually corrupt criminals working with intelligence agencies.

The bigger and more global your relevance, the more of a problem the abovementioned is relevant and important to you. 

Know that "On the floor is always on the floor, you dickhead [sic]" is actually a thing in IDCs, and we expect to see 3 layers of physical security to get on the floor. (PS: And "a cage is ALWAYS just a flex" + "Telephony next to compute is not a valid configuration in any known universe" + if you see an unmanned data center, is that a problem for them or a problem statement they are saying to you?).

Also note: To get these setup properly, you might find a situation where CS & EE people are going to need to talk to
each other. CS people (that do Discrete Mathematics and deal in systems where EVERYTHING is 'abstract') and
a real EE (whom do Real Mathematics and deal in systems where EVERYTHING is actually real physics and hard sciences)
are not supposed to talk too much as our mathematical tutelage is a little incompatible in places.
Just stay on topic and try to combine forces without talking to each other too much about "why", just "what & how".

Those are the people that are supposed to be quite measured about what they can and can't say to each other about their respective
fields, NOT governments/police vs. us.


### Setting up the Paradox NV75MW room corner PIR

Read the installers manual from start to finish. Have a CS EE around that has done some basic AI/ML tuition such that they
may have some sense of adversarial optimisation, sensor fusion, distance metrics and/or false positives & negatives 
at least at a theoretical level.

This sensor uses Electronic Engineering to fuse two input data sources (infared + microwave) to get a more
accurate and less sneakable/sneak-past environment. Do some robotics at Stanford to really understand why,
or think of it like this: two is always better than one. The vendor calls this "seetrue".
Do not overlap beams with these sensors or you may get false negatives caused by destructive cancellation/interference or
false positives cause by constructive cancellation/interference.

These are the DIP switch settings to use (I think - I haven't checked lately YMMY). 
This enables proper sensor fusion and tamper detection.
Read the manual and understand why:

<img src="physical-security/Paradox-NV75MW-DIP-Switches.jpg" width="500" />

```
1: ON  (LED = ON)
2: OFF (EDGE DETECT=DUAL SENSOR)
3: OFF (PET MODE=OFF/NO PETS + SEETRUE=ON)
4: ON  (SEETRUE=SOFT? YMMV)
```

Your installer is not going to be able to install this out of the box as the wiring 
is nonstandard for them, strict for us and requires an EE to interpret the manuals.
If they have problems, hand them this picture:

<img src="physical-security/Paradox-NV75MW-Pinout.jpg" width="500" />

(NB: I think this is the correct photo - it has been a while. Please confirm if you set one of these up)

Once they have a basic install done and you can walk past and see the PIR light go on, take control of the sensor and
tell the Installer to leave, then carefully adjust the DIP switches and sensor fusion rotary trimpots to get both
microwave + infrared working (tip: with the controls you have, try to configure the range on each separately, then
turn on fusion - this is not immediately possible at first glance after reading the manual, but it is if you
think about it). You may need to get the installer to show you the basics of "how do I tune the infrared distance 
using the trimpot and the sensor light?" first before solving the rest of the problem.

Also try to document your settings because these things do get changed on these sensors - governments/police hate them.
I do wish there was a one-way tab we could break off once we knew we had the sensor setup correctly so the controls then
couldn't be changed - tamper tape/tamper seals are useful in this regard, and have backup stock locked away should you
wish to install a new one because something has been tampered with. 

In terms of distances and tolerances - leave at least one footwidth length between the end of the sensor beam and the wall,
or you may get false positives from water moving through pipes or people in the next room, and expect to take a few attempts
before you get the sensitivity right.

NB: There are also some plastic twiddly bits on the internal lens cover plate to tweak the freznal lens. You might/will need to tweak them to the room dynamics. DO NOT LEAVE FINGERPRINTS ON OR TOUCH THE SENSORS. Someone that can handle chips without breaking off one solder ball or bending one pin is able to do this without touching the sensors.


### Setting up the DG467 360' ceiling mount PIR

These are a zero-config sensor, there is nothing else to do other than to get them into the correct spot and not have other
SKU/class of sensors overlapping the beam width area by some margin (these DG467s we do overlap as an array, however).
Their special power comes from setting up an array of these so that their 360' PIR beams overlap (by some margin)
so they can't be sneak past.

Read the manual, find the beam radius and make sure the beam areas DO overlap, but don't mix with other SKU/classes of sensors or things get confusing re: false positives.
Some margin means 0.25-0.5M in my world, s.t. you should be able to stand in a spot that lights up multiple sensors - they are quite sensitive.

This is what the box looks like:

<img src="physical-security/Paradox-DG467-Box.jpeg" width="500" />

And this is one installed in a ceiling with the sensor light on:

<img src="physical-security/Paradox-DG467-PIR.jpeg" width="500" />

E.G: For a ceiling height of 2680mm, a sensor distance of 4400mm in a grid pattern is sensible and will mean multiple sensors will glow red when standing in one position, making sneak-past quite difficult.

In some environments there may be some utility in providing an extra mild steel metal plate above
these to prevent tampering coming from the roof cavity above. Get something made up by your local metal fab if this
is a concern for you.

If you want to check the revision is correct, ask a full university qualified EE (not a half-baked CS EE such as myself) that can handle themselves in an Intel-spec chip-fab
(they do exist - globally) to contact the manufacturer and ask for "Timing Diagrams, Wiring Diagrams, Chip Wafer Die Picture Diagrams and OEM Manuals preferably on A0 in Intel Colour".
They won't send them to you. You need to be a proper EE to get these things.

NB: I'm not sure "A0 with Intel Colour" even exists anymore, but it was a thing once upon a time.
Also note that CS is not allowed to look at printed output that is from a plotter in colour (EE loves it).
Ask for monochrome only if you see multi-colour plotter output. It hurts my head anyways.
Also EE students aren't allowed to see Intel Colour until they are in Industry or it stuffs up their education.
If in doubt, talk to your local EE professor, but please make a donation to their endowment first before wasting their time:
it resolves industry/academia/government quid-pro-quo problems, and they really do need the money usually.
We do like good EE tutelage, and in the fullness of time, we now know interacting with CS is always dramatic for EE.

## Using Signal Messenger & #CyberTorture #FusionCenters

The spread of #Ericsson #AXE #SS7 telephony switches in #TelephonyDataCenters (not to be confused with #InternetDataCenters or #IDCs)
has caused us a little problem: The security of #SS7 switching is so bad that anyone from any nation state can use VOIP to access the
signalling channel to throw code at any #SS7 switch from anywhere in the world to surveil your calls. 

If you data is encapsulated in #SS7 #Data and there is compute nearby, then your data can be wiretapped and edited as well.
(NB: We do say "compute does not belong next to telephony in any known universe", and "telephony does not belong in IDCs". This is a problem with the recent proliferation of VOIP providers in Internet Data Centers)

#NSA & #CIA have since layered on top of this #CyberTorture #FusionCenters, and if you are an #EE, #CS or involved in #IDC ops, you will already be on a target list and the #FusionCenters will most likely be tapping your calls.

As a minimum risk treatment for #SS7 #Voice #Wiretapping, #SiliconValley has made availabile Signal Messenger - the no riff raff encrypted calls & messaging app - so we can try to communicate securely.

Do not communicate with #ComputerScience over insecure channels.

A joint note was signed by 5-Eyes (excluding the UK) on 4-Dec-2024, 
<a href="https://www.cisa.gov/resources-tools/resources/enhanced-visibility-and-hardening-guidance-communications-infrastructure">recommending the use of Signal Messenger</a> (<a href="https://signal.org/">https://signal.org/</a>).
The important bits are as follows:

<img src="physical-security/cisa-advice-signal.jpeg" width="600" />

For more information refer to my <a href="https://x.com/CompSciFutures/status/2047584011485421897?s=20">post on X</a>.

Note, if you are being targeted by a Fusion Center (aka Cyber Torture Black Site), then the following definition of No-Touch Cyber Torture from the UN will be relevant to you as you may experience some or all of these harassment techniques:

“<a href="https://www.ohchr.org/sites/default/files/Documents/Issues/Torture/Call/Individuals/Harrassmenttechniques.pdf">UN No Touch Cyber Torture Definition.</a>” UN OHCHR Cyber Torture Forum RFP, United Nations, 2021, <a href="https://www.ohchr.org/sites/default/files/Documents/Issues/Torture/Call/Individuals/Harrassmenttechniques.pdf">https://www.ohchr.org/sites/default/files/Documents/Issues/Torture/Call/Individuals/Harrassmenttechniques.pdf</a>.


## Stopping "Evil Maid" USB Unlock Key in Windows Hello

Local law enforcement DOES HAVE USB keys that when plugged into a Windows computer will bypass the Windows Hello login screen, and does sell them to organised crime & police informants for very small sums of money.
These are a constant problem in computer science labs the world over. I do wish Microsoft would stop log-modification when these things are used.

To stop this from happening, download and install "Yubico Login for Windows 10/11" from here:

<a href="https://www.yubico.com/products/computer-login-tools/">https://www.yubico.com/products/computer-login-tools/</a><br>

For Linux, use libpam-u2f from here:

<a href="https://support.yubico.com/s/article/Ubuntu-Linux-login-guide-U2F">Ubuntu Linux login guide (U2F)</a>
(Note that Linux uses the blue FIDO U2F keys)
<br>


<br>

You will need to:

- Purchase a <a href="https://www.yubico.com/au/product/yubikey-5-series/yubikey-5-nfc/">BLACK YubiKey 5 series USB key</a> (I recommend purchasing two - a primary key and a backup key you keep in the safe).

- Enroll the key using the Yubico Login tools on both your user account and administrator/root account.

- Put the Yubikey 5 series key into the USB port BEFORE logging in or unlocking your screen saver each time.

This is what the YubiKey 5 series looks like - it is quite different to the standard blue FIDO U2F keys:

<img src="physical-security/yubikey5anfc-hero.webp" width="500" /><br>


## Remote keystroke logging in Windows 11

Consider this:

<a href="https://x.com/raunak_yadush/status/2044740735216533564"><img src="physical-security/Windows-11-keylogger.png" width="500"></a>

I really do worry sometimes how Regulated Industry expects us to maintain the controls and integrity they
need so they can maintain their systems.
<a href="https://x.com/CompSciFutures/status/2044621286442446952?s=20">Where have all the 64-bit computers gone to</a>?
The ones we should be using? That were made this millenium, for this millenium by people like those 
from Xerox PARC from last millenium that really did know what they were doing, more so than today.

### Divesting from CIA controlled tech

- Get off Google & Microsoft Cloud (they have #McKinsey CEOs that like to 'oh-whoops' your data out of existence)
- Get off anything connected to #McKinsey or #InQTel - they are where #CIA psychos go to work when they don't have a CIA gig. They are CIA controlled.
- Your #local #police & #government work with McKinsey and InQTel so they can access CIA tech. Try to avoid them.
- Avoid #SaltLakeCity connected technology (e.g.: #Adobe. #NSA & #SaltLakeCity #Mormons are buddies because that's where their data center is, and #CIA controls #NSA).
- When #NSA is around, every OT network is an IOT network, and it's impossible to keep #OT off The Internet. 
- When #CIA is around, assume this: every speaker is a microphone, every microphone is a speaker. And every IOT is connected to CIA.

Get over it, that's reality. So Police, Office365, Azure, Windows 11 & Google Workspace (unless you can get on staff) is out,
otherwise forget about security anything. Welcome to the 2020s.

NB: Through a weird twist of fate, Xerox PARC & The Commonwealth actually owns the #SaltLakeCity land #NSA, #Adobe and #Mormons are on - don't ask, DYODD. FR.

Anyways - don't get too bogged down in this: At least you now know the risk profile and have a few good risk treatments. We can only use what we have available to us. But I do worry for the future.

## Classification labels and #Commerce vs. #Military vs. #Intelligence

- We (CS & EE) are classified as #civilian / #commerce, however secrectly, we actually have a classification label so secret no government is allowed to know about it: #Proprietary. Commerce can't function without #Proprietary.

- If you are in heavy duty #SiliconValley innovation or hardcore #ComputerScience like I am, then we carry an even more secret label: #FutureProprietary.

- Signals Intelligence/#SIGINT is actually #Military #Defence, but only in peacetime - not when #Military goes full #WAR. We work with/as Defence Industrial Contractors all the time. They are cool.

- #Intelligence is not allowed anywhere near #Military, #Defence, #Commerce or #Civillians. They are freeking bat-shit-crazy lunatics. If you ever need to communicate with intelligence, there are #DMZs you can communicate in but best to hand it to someone oboarded to 5-eyes like myself to handle.

- If you really have to speak to #Intelligence, there is always a "front door" in every country that is supposed to have sane peopple manning the phones/letterbox. Write your note on a piece of paper drop it in the box then RUN. RUN FOR YOUR LIVES! FR. This is a problem because "some things you do not write down" (actually lots of things in #ComputerScience). They understand that concept, just say those words. Or hand it to a #CS/#EE that has been onboarded to 5-eyes and they will fly to a DMZ (every 5-eyes approved site has a #DMZ nearby where we can talk as #Professional #Civillians - or is supposed to. I do miss the old days).

- And again: #Intelligence is not allowed near #Commerce, #Civillian, #Industry, #Academia and definitely not #proprietary.

- #Government is definitely not allowed to mess with #proprietary either, which dates back at least 1000 years via the #BritishEmpire/#RomanEmpire/#ChineseEmpire because: #SilkRoad, #Commerce, #Logistics & #TradeWinds was an amazing thing 1,000 years ago. 

- #Intelligence (such as CIA) is not allowed near #ComputerScience or #SiliconValley (so what is #McKinsey & #InQTel? - it's a hole in the network)

- What is 5 eyes? It's a system of treaties designed to prevent #Intelligence from putting holes in our network.

- My personal label is: #InternetCommerce. I represent the future and current #proprietary of #InternetCommerce, and I'm definitely listed in global databases as #ComputerScience and #SiliconValley, so I'm a DEFINITELY DO NOT COME NEAR ME.

- #Police these days we classify as #Intelligence, because they've been speaking to and use too much technology from #CIA & #NSA.

- Once upon a time #NSA (when they were No Such Agency) were respected and we could talk to them, but these days, they are just #CIA #Intelligence.

- If a nation state wants computers, it must have #ComputerScience. To have Computer Science, they must have #Modernity, which is only possible if they have #RulesBasedOrder. We are very committed to #RulesBasedOrder - it's a necessary requirement before learning properly good #ComputerScience. 

- The particular rule from #RulesBasedOrder that #CompSci requires to exist is at an absolute minimum: "Respecting the #Privacy of #Proprietary"

- The second rule from #RulesBasedOrder that #Government must adhere to is: "#Intelligence is not allowed to move one single chess piece, ever"

- And #CIA is premised on this #RulesBasedOrder rule: "#CIA cannot exist without #Compartmentalisation". #Compartmentalisation died ages ago due to globalization, and #CIA have been off the chain ever since.

- NB: In USA, there is the no-write-down rule associated with the <a href="https://medium.com/@lydia.cao26/security-policies-the-bell-lapadula-model-and-the-biba-model-24ddb500c8a1">Bell-LaPadula</a> model. This may be relevant to you - I ignore it because #proprietary is so much more secret than any label any government anything has, their top top top top secret ends well before our "Public Corpus of Knowledge" begins.

- The only solution I see to this moving forward is: #ComputerScienceWithGuns. I have seen it before during peak #ServerMasters era, it's not really my style, but it does work. Soon #CS schools will include #BasicWeaponsTraining from #Military or #SIGINT, or have it as a prerequisite.

Violate this framework and you will all be unwinding #Modernity and #Civilization and going back to #HunterGatherers where 100% of your time is about food, for everyone on the planet.

HTH.

## Use Cloud Forensics to keep track of your MICROSOFT COPRORATION "cl0wd" files - Personal & Enterprise

I've also made a rather nifty tool to keep track of your Microsoft "cl0wd" files, before they get nuked out of existence and then your whole digital life and boom your company is gone:

Announcing "Cloud Forensics"....

Run this regularly to keep track of lost/missing/damaged files on #OneDrive, #O365 + E3/E5 #SharePoint. Use this to keep track of your files. It's diff-able. Enterprise & Personal. All of $MSFT #MSFT #Microsoft #MicrosoftCorporation cl0wd. #CloudForensics.

See: https://github.com/Enertium/MSFT-Cloud-Forensics

Good Luck!

> For more hot tips on privacy & security, take a look at the <a href="https://github.com/beerisgood/Security-link-collection">BeerIsGood Security-link-collection</a>.

Q.E.D

