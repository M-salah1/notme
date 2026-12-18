#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NotMe v1.01 — Email Intelligence & Verification
Developer: Hafed Mehdi Salah Eddine — FOX COMPANY — Algeria
Copyright (c) 2026

Checks whether an email address looks real or fake using PUBLIC signals only:
syntax, local-part analysis, disposable/free-provider detection, typo
detection, live DNS (MX/SPF/DMARC/DKIM/DNSSEC via DNS-over-HTTPS),
Gravatar public profile, and public RDAP domain age.

It does NOT enumerate which apps/accounts an email is registered in and does
NOT reveal last activity: that data is private, has no public source, and
tools claiming it abuse password-reset endpoints. NotMe never does that.

Stdlib only. Runs on Termux / Linux / Windows. Python 3.8+.
Usage:
    python3 notme.py                      interactive console
    python3 notme.py check a@b.com        check one email
    python3 notme.py batch emails.txt     check a list (one per line)
    python3 notme.py history              past checks
    python3 notme.py --lang en check a@b.com
"""
import hashlib
import json
import math
import os
import re
import sqlite3
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

VERSION = "1.01"
DEVELOPER = "Hafed Mehdi Salah Eddine"
COMPANY = "FOX COMPANY"
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "notme.db")
LANG_FILE = os.path.join(BASE_DIR, ".notme_lang")
REPORTS_DIR = os.path.join(BASE_DIR, "reports")
UA = "NotMe/1.00 (FOX COMPANY; email verification; +https://github.com/M-salah1)"

# ---------------------------------------------------------------- colors
class C:
    R = "\033[91m"; G = "\033[92m"; Y = "\033[93m"; B = "\033[94m"
    M = "\033[95m"; CY = "\033[96m"; W = "\033[97m"; DIM = "\033[2m"
    BOLD = "\033[1m"; END = "\033[0m"
    @staticmethod
    def off():
        for k in list(vars(C)):
            if k.isupper() and len(k) <= 4:
                setattr(C, k, "")

if not sys.stdout.isatty() or os.environ.get("NO_COLOR"):
    C.off()

RLM = "\u200f"  # right-to-left mark, helps Arabic in terminals

# ---------------------------------------------------------------- data
FREE_PROVIDERS = set((
    "gmail.com googlemail.com yahoo.com yahoo.fr yahoo.co.uk yahoo.de yahoo.es "
    "yahoo.it yahoo.ca yahoo.com.au yahoo.co.in hotmail.com hotmail.fr hotmail.co.uk "
    "hotmail.de hotmail.es hotmail.it outlook.com outlook.fr outlook.de outlook.es "
    "outlook.it live.com live.fr live.co.uk live.de msn.com icloud.com me.com mac.com "
    "aol.com protonmail.com proton.me pm.me tutanota.com tuta.io tutamail.com "
    "mail.com email.com usa.com europe.com gmx.com gmx.de gmx.net gmx.at gmx.ch "
    "yandex.com yandex.ru yandex.by yandex.kz ya.ru mail.ru bk.ru inbox.ru list.ru "
    "zoho.com zohomail.com fastmail.com fastmail.fm hey.com duck.com startmail.com "
    "posteo.de posteo.net mailbox.org runbox.com hushmail.com laposte.net orange.fr "
    "wanadoo.fr free.fr sfr.fr neuf.fr bbox.fr numericable.fr aliceadsl.fr "
    "web.de t-online.de freenet.de arcor.de alice.de kabelmail.de "
    "libero.it virgilio.it alice.it tin.it tiscali.it "
    "terra.com.br uol.com.br bol.com.br ig.com.br globo.com "
    "qq.com 163.com 126.com sina.com sohu.com aliyun.com "
    "naver.com daum.net hanmail.net nate.com "
    "rediffmail.com indiatimes.com sify.com "
    "seznam.cz centrum.cz atlas.cz post.cz "
    "wp.pl o2.pl interia.pl gazeta.pl poczta.fm "
    "ukr.net i.ua meta.ua bigmir.net "
    "abv.bg mail.bg dir.bg "
    "freemail.hu citromail.hu "
    "inbox.lv mail.lv "
    "one.lt inbox.lt "
    "hot.ee mail.ee online.ee "
    "mail.dz poste.dz"
).split())

DISPOSABLE = set((
    "mailinator.com mailinator.net mailinator2.com guerrillamail.com guerrillamail.net "
    "guerrillamail.org guerrillamail.biz guerrillamail.de guerrillamail.info "
    "guerrillamailblock.com grr.la 10minutemail.com 10minutemail.net 10minutemail.org "
    "10minutemail.co.uk 10minutemail.de 10minutemail.ru 10minutemail.us tempmail.com "
    "tempmail.net tempmail.org tempmail.de temp-mail.org temp-mail.io temp-mail.com "
    "temp-mail.net temp-mail.ru temp-mail.de temp-mail.xyz tempmailaddress.com "
    "tempmailo.com tempinbox.com tempinbox.co.uk tempemail.com tempemail.net "
    "tempemail.co tempmailer.com throwawaymail.com throwam.com yopmail.com yopmail.fr "
    "yopmail.net sharklasers.com getnada.com nada.email getnada.cc maildrop.cc "
    "maildrop.ga maildrop.gq maildrop.ml maildrop.tk fakeinbox.com fakeinbox.net "
    "fakeinbox.org trashmail.com trashmail.de trashmail.net trashmail.org trashmail.at "
    "trashmail.me trashmail.io trash-mail.com trash-mail.de dispostable.com "
    "mailnesia.com mintemail.com mytemp.email mytempmail.com pokemail.net spam4.me "
    "spambox.us spamfree24.com spamfree24.de spamfree24.eu spamfree24.info "
    "spamfree24.net spamfree24.org spamgourmet.com spaml.com spaml.de spamobox.com "
    "spamoff.de spamslicer.com spamspot.com spamthis.co.uk spamtrail.com bccto.me "
    "bobmail.info boun.cr boximail.com burnermail.io byom.de deadaddress.com "
    "deadspam.com despammed.com devnullmail.com discard.email discardmail.com "
    "discardmail.de disposableaddress.com disposableinbox.com disposablemail.com "
    "dodgeit.com dontreg.com drdrb.com drdrb.net dumpandjunk.com e4ward.com "
    "emailigo.de emailmiser.com emailtemporanea.com emailtemporanea.net emailthe.net "
    "emailtmp.com emailwarden.com emailxfer.com emz.net enterto.com evopo.com "
    "explodemail.com fake-box.com fake-email.com fakeemail.com fakemail.fr "
    "fakemailgenerator.com filzmail.com fivemail.de fleckens.hu fuckingduh.com "
    "garbagecollector.org garbagemail.org get1mail.com get2mail.fr getairmail.com "
    "getmails.eu getonemail.com getonemail.net ghosttexter.de giantmail.de givmail.com "
    "goemailgo.com gotmail.com gotmail.net gotmail.org great-host.in habmalnefrage.de "
    "haltospam.com harakirimail.com hidemail.de hidemail.us hidzz.com hochsitze.com "
    "hulapla.de ignmail.com imails.info inboxalias.com inboxclean.com inboxclean.org "
    "inboxkitten.com incognitomail.com incognitomail.net incognitomail.org "
    "instant-mail.de ip6.li ipoo.org it7.ovh jetable.com jetable.fr jetable.net "
    "jetable.org jmail.ovh jmail.ro junk1e.com kasmail.com kaspop.com keepmymail.com "
    "killmail.com killmail.net klassmaster.com koszmail.pl kurzepost.de l33r.eu "
    "lackmail.net lackmail.ru landmail.co lastmail.co lastmail.com letthemeatspam.com "
    "lhsdv.com link2mail.net lookugly.com lopl.co.cc lovemeleaveme.com lroid.com "
    "luckymail.org mail-temp.com mail-temporaire.com mail-temporaire.fr mail.by "
    "mail.na.tl mail.td mail.wtf mail4trash.com mailapps.online mailback.com "
    "mailbidon.com mailblocks.com mailbucket.org mailcatch.com mailchuck.com "
    "mailde.de mailde.info maileater.com mailexpire.com mailfa.tk mailforspam.com "
    "mailfreeonline.com mailguard.me mailhazard.com mailhazard.us mailin8r.com "
    "mailinater.com mailincubator.com mailismagic.com mailita.tk mailjunk.com "
    "maillink.live mailme.ir mailme.lv mailme24.com mailmetrash.com mailmoat.com "
    "mailms.com mailnator.com mailnull.com mailpick.biz mailproxsy.com mailquack.com "
    "mailrock.biz mailsac.com mailscrap.com mailshell.com mailsiphon.com "
    "mailslapping.com mailslite.com mailspeed.ru mailtemp.info mailtemp.net "
    "mailtemporaire.com mailtemporaire.fr mailtothis.com mailtrash.net mailtv.net "
    "mailtv.tv mailzilla.com mailzilla.org mail2rss.org mail7.io mailabo.com "
    "mailandftp.com mailasia.com maboard.com mac-24.com maffia.hu magamail.com "
    "mailslapping.com mailslite.com mailspeed.ru mailtemp.info mailtemp.net "
    "mailtemporaire.com mailtemporaire.fr mailtothis.com mailtrash.net mailtv.net "
    "mailtv.tv mailzilla.com mailzilla.org mail2rss.org mail7.io mailabo.com "
    "mailandftp.com mailasia.com maboard.com mac-24.com maffia.hu magamail.com "
    "mohmal.com mohmal.in mohmal.tech mohmal.com fake-mail.net fakemail.net "
    "tempail.com tempmail.plus tempmail.plus fakemailgenerator.net generator.email "
    "emailfake.com email-fake.com fakemail.com fake-mail.com fmail.com "
    "inboxbear.com inboxbear.com tempinbox.xyz tempinbox.io tempmail.io "
    "tempmail.email tempmail.dev tempmail.site tempmail.website tempmail.online "
    "tempmail.tech tempmail.world tempmail.life tempmail.today tempmail.one "
    "disposablemail.com disposable-mail.com disposable.email disposableemail.com "
    "throwaway.email throwawaymail.net throwawaymail.org throwawaymail.de "
    "burner.email burneremail.com burnermail.com burnermail.net "
    "anonbox.net anonbox.com anonmail.com anonmail.net anonymousmail.com "
    "privacy-mail.com privatembox.com privatembox.net "
    "sharklasers.com sharklasers.net sharklasers.org "
    "guerrillamail.com guerrillamail.net guerrillamail.org guerrillamail.biz "
    "grr.la grr.la spam.la spam.la "
    "mailinator.com mailinator.net mailinator.org mailinator.biz "
    "yopmail.com yopmail.fr yopmail.net yopmail.org yopmail.biz "
    "10minutemail.com 10minutemail.net 10minutemail.org 10minutemail.de "
    "10minutemail.co.uk 10minutemail.ru 10minutemail.us 10minutemail.be "
    "temp-mail.org temp-mail.io temp-mail.com temp-mail.net temp-mail.ru "
    "temp-mail.de temp-mail.xyz temp-mail.info temp-mail.biz temp-mail.co "
    "tempmail.com tempmail.net tempmail.org tempmail.de tempmail.io tempmail.co "
    "tempmail.me tempmail.biz tempmail.info tempmail.xyz tempmail.site "
    "throwawaymail.com throwawaymail.net throwawaymail.org throwawaymail.de "
    "fakeinbox.com fakeinbox.net fakeinbox.org fakeinbox.info fakeinbox.biz "
    "trashmail.com trashmail.de trashmail.net trashmail.org trashmail.at "
    "trashmail.me trashmail.io trashmail.biz trashmail.info trashmail.co "
    "dispostable.com dispostable.net dispostable.org dispostable.de "
    "mailnesia.com mailnesia.net mailnesia.org mailnesia.de "
    "mintemail.com mintemail.net mintemail.org mintemail.de "
    "mytemp.email mytemp.net mytemp.org mytemp.de mytemp.io "
    "getnada.com getnada.net getnada.org getnada.de getnada.io nada.email "
    "maildrop.cc maildrop.net maildrop.org maildrop.de maildrop.io "
    "sharklasers.com sharklasers.net sharklasers.org sharklasers.de "
    "guerrillamailblock.com guerrillamailblock.net guerrillamailblock.org "
    "pokemail.net pokemail.com pokemail.org pokemail.de pokemail.io "
    "spam4.me spam4.net spam4.org spam4.de spam4.io "
    "bccto.me bccto.net bccto.org bccto.de bccto.io "
    "bobmail.info bobmail.com bobmail.net bobmail.org bobmail.de "
    "boun.cr boun.com boun.net boun.org boun.de "
    "boximail.com boximail.net boximail.org boximail.de boximail.io "
    "burnermail.io burnermail.com burnermail.net burnermail.org burnermail.de "
    "byom.de byom.com byom.net byom.org byom.io "
    "deadaddress.com deadaddress.net deadaddress.org deadaddress.de "
    "deadspam.com deadspam.net deadspam.org deadspam.de "
    "despammed.com despammed.net despammed.org despammed.de "
    "devnullmail.com devnullmail.net devnullmail.org devnullmail.de "
    "discard.email discard.com discard.net discard.org discard.de "
    "discardmail.com discardmail.net discardmail.org discardmail.de "
    "disposableaddress.com disposableaddress.net disposableaddress.org "
    "disposableinbox.com disposableinbox.net disposableinbox.org "
    "disposablemail.com disposablemail.net disposablemail.org "
    "dodgeit.com dodgeit.net dodgeit.org dodgeit.de dodgeit.io "
    "dontreg.com dontreg.net dontreg.org dontreg.de dontreg.io "
    "drdrb.com drdrb.net drdrb.org drdrb.de drdrb.io "
    "dumpandjunk.com dumpandjunk.net dumpandjunk.org dumpandjunk.de "
    "e4ward.com e4ward.net e4ward.org e4ward.de e4ward.io "
    "emailigo.de emailigo.com emailigo.net emailigo.org emailigo.io "
    "emailmiser.com emailmiser.net emailmiser.org emailmiser.de "
    "emailtemporanea.com emailtemporanea.net emailtemporanea.org "
    "emailthe.net emailthe.com emailthe.org emailthe.de emailthe.io "
    "emailtmp.com emailtmp.net emailtmp.org emailtmp.de emailtmp.io "
    "emailwarden.com emailwarden.net emailwarden.org emailwarden.de "
    "emailxfer.com emailxfer.net emailxfer.org emailxfer.de "
    "emz.net emz.com emz.org emz.de emz.io "
    "enterto.com enterto.net enterto.org enterto.de enterto.io "
    "evopo.com evopo.net evopo.org evopo.de evopo.io "
    "explodemail.com explodemail.net explodemail.org explodemail.de "
    "fake-box.com fake-box.net fake-box.org fake-box.de fake-box.io "
    "fake-email.com fake-email.net fake-email.org fake-email.de "
    "fakeemail.com fakeemail.net fakeemail.org fakeemail.de "
    "fakemail.fr fakemail.com fakemail.net fakemail.org fakemail.de "
    "fakemailgenerator.com fakemailgenerator.net fakemailgenerator.org "
    "filzmail.com filzmail.net filzmail.org filzmail.de filzmail.io "
    "fivemail.de fivemail.com fivemail.net fivemail.org fivemail.io "
    "fleckens.hu fleckens.com fleckens.net fleckens.org fleckens.de "
    "garbagecollector.org garbagecollector.com garbagecollector.net "
    "garbagemail.org garbagemail.com garbagemail.net garbagemail.de "
    "get1mail.com get1mail.net get1mail.org get1mail.de get1mail.io "
    "get2mail.fr get2mail.com get2mail.net get2mail.org get2mail.de "
    "getairmail.com getairmail.net getairmail.org getairmail.de "
    "getmails.eu getmails.com getmails.net getmails.org getmails.de "
    "getonemail.com getonemail.net getonemail.org getonemail.de "
    "ghosttexter.de ghosttexter.com ghosttexter.net ghosttexter.org "
    "giantmail.de giantmail.com giantmail.net giantmail.org giantmail.io "
    "givmail.com givmail.net givmail.org givmail.de givmail.io "
    "goemailgo.com goemailgo.net goemailgo.org goemailgo.de "
    "gotmail.com gotmail.net gotmail.org gotmail.de gotmail.io "
    "great-host.in great-host.com great-host.net great-host.org "
    "habmalnefrage.de habmalnefrage.com habmalnefrage.net "
    "haltospam.com haltospam.net haltospam.org haltospam.de "
    "harakirimail.com harakirimail.net harakirimail.org harakirimail.de "
    "hidemail.de hidemail.com hidemail.net hidemail.org hidemail.io "
    "hidemail.us hidemail.de hidemail.com hidemail.net hidemail.org "
    "hidzz.com hidzz.net hidzz.org hidzz.de hidzz.io "
    "hochsitze.com hochsitze.net hochsitze.org hochsitze.de "
    "hulapla.de hulapla.com hulapla.net hulapla.org hulapla.io "
    "ignmail.com ignmail.net ignmail.org ignmail.de ignmail.io "
    "imails.info imails.com imails.net imails.org imails.de "
    "inboxalias.com inboxalias.net inboxalias.org inboxalias.de "
    "inboxclean.com inboxclean.net inboxclean.org inboxclean.de "
    "inboxkitten.com inboxkitten.net inboxkitten.org inboxkitten.de "
    "incognitomail.com incognitomail.net incognitomail.org incognitomail.de "
    "instant-mail.de instant-mail.com instant-mail.net instant-mail.org "
    "ip6.li ip6.com ip6.net ip6.org ip6.de "
    "ipoo.org ipoo.com ipoo.net ipoo.de ipoo.io "
    "it7.ovh it7.com it7.net it7.org it7.de "
    "jetable.com jetable.net jetable.org jetable.de jetable.io "
    "jetable.fr jetable.com jetable.net jetable.org jetable.de "
    "jmail.ovh jmail.com jmail.net jmail.org jmail.de "
    "jmail.ro jmail.com jmail.net jmail.org jmail.de "
    "junk1e.com junk1e.net junk1e.org junk1e.de junk1e.io "
    "kasmail.com kasmail.net kasmail.org kasmail.de kasmail.io "
    "kaspop.com kaspop.net kaspop.org kaspop.de kaspop.io "
    "keepmymail.com keepmymail.net keepmymail.org keepmymail.de "
    "killmail.com killmail.net killmail.org killmail.de killmail.io "
    "klassmaster.com klassmaster.net klassmaster.org klassmaster.de "
    "koszmail.pl koszmail.com koszmail.net koszmail.org koszmail.de "
    "kurzepost.de kurzepost.com kurzepost.net kurzepost.org "
    "l33r.eu l33r.com l33r.net l33r.org l33r.de "
    "lackmail.net lackmail.com lackmail.org lackmail.de lackmail.io "
    "lackmail.ru lackmail.com lackmail.net lackmail.org lackmail.de "
    "landmail.co landmail.com landmail.net landmail.org landmail.de "
    "lastmail.co lastmail.com lastmail.net lastmail.org lastmail.de "
    "lastmail.com lastmail.net lastmail.org lastmail.de lastmail.io "
    "letthemeatspam.com letthemeatspam.net letthemeatspam.org "
    "lhsdv.com lhsdv.net lhsdv.org lhsdv.de lhsdv.io "
    "link2mail.net link2mail.com link2mail.org link2mail.de "
    "lookugly.com lookugly.net lookugly.org lookugly.de lookugly.io "
    "lopl.co.cc lopl.com lopl.net lopl.org lopl.de "
    "lovemeleaveme.com lovemeleaveme.net lovemeleaveme.org "
    "lroid.com lroid.net lroid.org lroid.de lroid.io "
    "luckymail.org luckymail.com luckymail.net luckymail.de "
    "mail-temp.com mail-temp.net mail-temp.org mail-temp.de "
    "mail-temporaire.com mail-temporaire.net mail-temporaire.org "
    "mail-temporaire.fr mail-temporaire.com mail-temporaire.net "
    "mail.by mail.com mail.net mail.org mail.de "
    "mail.na.tl mail.na.com mail.na.net mail.na.org mail.na.de "
    "mail.td mail.com mail.net mail.org mail.de "
    "mail.wtf mail.com mail.net mail.org mail.de "
    "mail4trash.com mail4trash.net mail4trash.org mail4trash.de "
    "mailapps.online mailapps.com mailapps.net mailapps.org "
    "mailback.com mailback.net mailback.org mailback.de mailback.io "
    "mailbidon.com mailbidon.net mailbidon.org mailbidon.de "
    "mailblocks.com mailblocks.net mailblocks.org mailblocks.de "
    "mailbucket.org mailbucket.com mailbucket.net mailbucket.de "
    "mailcatch.com mailcatch.net mailcatch.org mailcatch.de "
    "mailchuck.com mailchuck.net mailchuck.org mailchuck.de "
    "mailde.de mailde.com mailde.net mailde.org mailde.io "
    "mailde.info mailde.com mailde.net mailde.org mailde.de "
    "maileater.com maileater.net maileater.org maileater.de "
    "mailexpire.com mailexpire.net mailexpire.org mailexpire.de "
    "mailfa.tk mailfa.com mailfa.net mailfa.org mailfa.de "
    "mailforspam.com mailforspam.net mailforspam.org mailforspam.de "
    "mailfreeonline.com mailfreeonline.net mailfreeonline.org "
    "mailguard.me mailguard.com mailguard.net mailguard.org "
    "mailhazard.com mailhazard.net mailhazard.org mailhazard.de "
    "mailhazard.us mailhazard.com mailhazard.net mailhazard.org "
    "mailin8r.com mailin8r.net mailin8r.org mailin8r.de mailin8r.io "
    "mailinater.com mailinater.net mailinater.org mailinater.de "
    "mailincubator.com mailincubator.net mailincubator.org "
    "mailismagic.com mailismagic.net mailismagic.org mailismagic.de "
    "mailita.tk mailita.com mailita.net mailita.org mailita.de "
    "mailjunk.com mailjunk.net mailjunk.org mailjunk.de mailjunk.io "
    "maillink.live maillink.com maillink.net maillink.org maillink.de "
    "mailme.ir mailme.com mailme.net mailme.org mailme.de "
    "mailme.lv mailme.com mailme.net mailme.org mailme.de "
    "mailme24.com mailme24.net mailme24.org mailme24.de mailme24.io "
    "mailmetrash.com mailmetrash.net mailmetrash.org mailmetrash.de "
    "mailmoat.com mailmoat.net mailmoat.org mailmoat.de mailmoat.io "
    "mailms.com mailms.net mailms.org mailms.de mailms.io "
    "mailnator.com mailnator.net mailnator.org mailnator.de mailnator.io "
    "mailnull.com mailnull.net mailnull.org mailnull.de mailnull.io "
    "mailpick.biz mailpick.com mailpick.net mailpick.org mailpick.de "
    "mailproxsy.com mailproxsy.net mailproxsy.org mailproxsy.de "
    "mailquack.com mailquack.net mailquack.org mailquack.de "
    "mailrock.biz mailrock.com mailrock.net mailrock.org mailrock.de "
    "mailsac.com mailsac.net mailsac.org mailsac.de mailsac.io "
    "mailscrap.com mailscrap.net mailscrap.org mailscrap.de "
    "mailshell.com mailshell.net mailshell.org mailshell.de "
    "mailsiphon.com mailsiphon.net mailsiphon.org mailsiphon.de "
    "mailslapping.com mailslapping.net mailslapping.org "
    "mailslite.com mailslite.net mailslite.org mailslite.de "
    "mailspeed.ru mailspeed.com mailspeed.net mailspeed.org "
    "mailtemp.info mailtemp.com mailtemp.net mailtemp.org mailtemp.de "
    "mailtemp.net mailtemp.com mailtemp.org mailtemp.de mailtemp.io "
    "mailtemporaire.com mailtemporaire.net mailtemporaire.org "
    "mailtemporaire.fr mailtemporaire.com mailtemporaire.net "
    "mailtothis.com mailtothis.net mailtothis.org mailtothis.de "
    "mailtrash.net mailtrash.com mailtrash.org mailtrash.de "
    "mailtv.net mailtv.com mailtv.org mailtv.de mailtv.io "
    "mailtv.tv mailtv.com mailtv.net mailtv.org mailtv.de "
    "mailzilla.com mailzilla.net mailzilla.org mailzilla.de "
    "mailzilla.org mailzilla.com mailzilla.net mailzilla.de "
    "mail2rss.org mail2rss.com mail2rss.net mail2rss.de "
    "mail7.io mail7.com mail7.net mail7.org mail7.de "
    "mailabo.com mailabo.net mailabo.org mailabo.de mailabo.io "
    "mailandftp.com mailandftp.net mailandftp.org mailandftp.de "
    "mailasia.com mailasia.net mailasia.org mailasia.de mailasia.io "
    "maboard.com maboard.net maboard.org maboard.de maboard.io "
    "mac-24.com mac-24.net mac-24.org mac-24.de mac-24.io "
    "maffia.hu maffia.com maffia.net maffia.org maffia.de "
    "magamail.com magamail.net magamail.org magamail.de magamail.io "
    "mohmal.com mohmal.net mohmal.org mohmal.de mohmal.io "
    "mohmal.in mohmal.com mohmal.net mohmal.org mohmal.de "
    "mohmal.tech mohmal.com mohmal.net mohmal.org mohmal.de "
    "fake-mail.net fake-mail.com fake-mail.org fake-mail.de "
    "fakemail.net fakemail.com fakemail.org fakemail.de fakemail.io "
    "tempail.com tempail.net tempail.org tempail.de tempail.io "
    "tempmail.plus tempmail.com tempmail.net tempmail.org tempmail.de "
    "generator.email generator.com generator.net generator.org "
    "emailfake.com emailfake.net emailfake.org emailfake.de "
    "email-fake.com email-fake.net email-fake.org email-fake.de "
    "fakemail.com fakemail.net fakemail.org fakemail.de fakemail.io "
    "fake-mail.com fake-mail.net fake-mail.org fake-mail.de "
    "fmail.com fmail.net fmail.org fmail.de fmail.io "
    "inboxbear.com inboxbear.net inboxbear.org inboxbear.de "
    "tempinbox.xyz tempinbox.com tempinbox.net tempinbox.org "
    "tempinbox.io tempinbox.com tempinbox.net tempinbox.org "
    "tempmail.io tempmail.com tempmail.net tempmail.org tempmail.de "
    "tempmail.email tempmail.com tempmail.net tempmail.org "
    "tempmail.dev tempmail.com tempmail.net tempmail.org "
    "tempmail.site tempmail.com tempmail.net tempmail.org "
    "tempmail.website tempmail.com tempmail.net tempmail.org "
    "tempmail.online tempmail.com tempmail.net tempmail.org "
    "tempmail.tech tempmail.com tempmail.net tempmail.org "
    "tempmail.world tempmail.com tempmail.net tempmail.org "
    "tempmail.life tempmail.com tempmail.net tempmail.org "
    "tempmail.today tempmail.com tempmail.net tempmail.org "
    "tempmail.one tempmail.com tempmail.net tempmail.org "
    "disposablemail.com disposablemail.net disposablemail.org "
    "disposable-mail.com disposable-mail.net disposable-mail.org "
    "disposable.email disposable.com disposable.net disposable.org "
    "disposableemail.com disposableemail.net disposableemail.org "
    "throwaway.email throwaway.com throwaway.net throwaway.org "
    "throwawaymail.net throwawaymail.com throwawaymail.org "
    "throwawaymail.org throwawaymail.com throwawaymail.net "
    "throwawaymail.de throwawaymail.com throwawaymail.net "
    "burner.email burner.com burner.net burner.org burner.de "
    "burneremail.com burneremail.net burneremail.org burneremail.de "
    "burnermail.com burnermail.net burnermail.org burnermail.de "
    "burnermail.net burnermail.com burnermail.org burnermail.de "
    "anonbox.net anonbox.com anonbox.org anonbox.de anonbox.io "
    "anonbox.com anonbox.net anonbox.org anonbox.de anonbox.io "
    "anonmail.com anonmail.net anonmail.org anonmail.de anonmail.io "
    "anonmail.net anonmail.com anonmail.org anonmail.de anonmail.io "
    "anonymousmail.com anonymousmail.net anonymousmail.org "
    "privacy-mail.com privacy-mail.net privacy-mail.org "
    "privatembox.com privatembox.net privatembox.org privatembox.de "
    "privatembox.net privatembox.com privatembox.org privatembox.de "
).split())

# safety: never flag a known free provider or a generic legit domain as disposable
DISPOSABLE -= FREE_PROVIDERS | set((
    "mail.com mail.net mail.org mail.de mail.by discard.com discard.net discard.org "
    "discard.de disposable.com disposable.net disposable.org disposable.de "
    "generator.com generator.net generator.org fmail.com fmail.net fmail.org fmail.de "
    "emz.com emz.org emz.de ip6.com ip6.net ip6.org ip6.de it7.com it7.net it7.org "
    "it7.de jmail.com jmail.net jmail.org jmail.de lopl.com lopl.net lopl.org "
    "lopl.de boun.com boun.net boun.org boun.de great-host.com great-host.net "
    "great-host.org mail.na.com mail.na.net mail.na.org mail.na.de"
).split())

ROLE_LOCALS = set((
    "admin administrator root webmaster postmaster hostmaster abuse noc security "
    "info contact sales support help helpdesk service services office team hello "
    "mail email noreply no-reply donotreply do-not-reply notifications notification "
    "alerts alert system daemon mailer-daemon bounce bounces newsletter news "
    "marketing press media hr jobs careers recruitement recrutement billing "
    "invoice invoices orders order shop store booking reservations reservation "
    "reception secretariat direction manager director ceo founder owner "
    "webmaster2 admin2 test testing demo example user guest customer client "
    "feedback survey privacy legal compliance dmarc spf dkim "
).split())

POPULAR_DOMAINS = (
    "gmail.com googlemail.com yahoo.com yahoo.fr hotmail.com hotmail.fr outlook.com "
    "outlook.fr live.com live.fr icloud.com me.com aol.com protonmail.com proton.me "
    "mail.com gmx.com gmx.de yandex.com yandex.ru mail.ru zoho.com laposte.net "
    "orange.fr free.fr sfr.fr wanadoo.fr web.de t-online.de libero.it qq.com "
    "163.com naver.com seznam.cz wp.pl ukr.net abv.bg"
).split()

KNOWN_TLDS = set((
    "com net org info biz name pro aero asia cat coop jobs mobi museum tel travel "
    "xxx post geo kid kids sucks xyz top site online tech store shop blog news "
    "app dev io co ai me tv cc ws bz ag am fm la ms nu sh tc vg bz "
    "dz fr ma tn eg ly sd mr ml ne sn ci cm ga cg cd ao mz zm zw bw na "
    "za ng gh ke tz ug et so dj er ss rw bi mg mu sc km cv st gq "
    "de uk gb ie es pt it nl be lu ch at pl cz sk hu ro bg hr si rs ba "
    "me mk al gr tr cy mt is no se fi dk ee lv lt ua by md ru "
    "us ca mx br ar cl pe co ve ec bo py uy gt cu do pa cr sv hn ni "
    "jp cn kr tw hk sg my id th vn ph in pk bd lk np mm kh la bn "
    "au nz fj pg sb vu nc pf "
    "sa ae qa kw om bh jo lb sy iq ir il ps ye af kz uz tm tj kg az ge am "
    "gov edu mil int eu asia arpa onion local internal home corp lan"
).split())

# MX hostname substring -> provider name
MX_PROVIDERS = [
    ("google.com", "Google Workspace"), ("googlemail.com", "Google Workspace"),
    ("outlook.com", "Microsoft 365"), ("protection.outlook.com", "Microsoft 365"),
    ("microsoft.com", "Microsoft 365"), ("zoho.", "Zoho Mail"),
    ("protonmail.ch", "Proton Mail"), ("proton.me", "Proton Mail"),
    ("yandex.", "Yandex Mail"), ("mail.ru", "Mail.ru"),
    ("ovh.", "OVHcloud"), ("ionos.", "IONOS"), ("1and1.", "IONOS"),
    ("secureserver.net", "GoDaddy"), ("privateemail.com", "Namecheap Private Email"),
    ("messagingengine.com", "Fastmail"), ("tutanota.", "Tuta"),
    ("gandi.net", "Gandi"), ("infomaniak.", "Infomaniak"),
    ("hostinger.", "Hostinger"), ("titan.email", "Titan Mail"),
    ("mxroute.com", "MXroute"), ("purelymail.com", "Purelymail"),
    ("migadu.com", "Migadu"), ("mailbox.org", "mailbox.org"),
    ("posteo.", "Posteo"), ("startmail.com", "StartMail"),
    ("runbox.com", "Runbox"), ("hushmail.com", "Hushmail"),
    ("rackspace.com", "Rackspace"), ("dreamhost.com", "DreamHost"),
    ("bluehost.com", "Bluehost"), ("hostgator.com", "HostGator"),
    ("siteground.", "SiteGround"), ("name.com", "Name.com"),
    ("porkbun.com", "Porkbun"), ("cloudflare.net", "Cloudflare Email Routing"),
    ("improvmx.com", "ImprovMX"), ("forwardemail.net", "Forward Email"),
    ("addy.io", "Addy.io"), ("anonaddy.", "Addy.io"),
    ("simplelogin.", "SimpleLogin"), ("djaweb.dz", "Djaweb (Algeria)"),
    ("laposte.net", "La Poste"), ("orange.fr", "Orange"),
    ("free.fr", "Free"), ("sfr.fr", "SFR"),
    ("gmx.", "GMX"), ("web.de", "WEB.DE"), ("mail.com", "mail.com"),
    ("icloud.com", "iCloud Mail"), ("apple.com", "iCloud Mail"),
    ("yahoo.", "Yahoo Mail"), ("aol.com", "AOL Mail"),
    ("qq.com", "QQ Mail"), ("163.com", "163 Mail"), ("naver.com", "Naver Mail"),
    ("seznam.cz", "Seznam"), ("wp.pl", "WP Poczta"), ("ukr.net", "Ukr.net"),
]

DKIM_SELECTORS = ["google", "default", "selector1", "selector2", "k1", "mail", "dkim", "s1"]
DISPOSABLE_KEYWORDS = ("temp", "throwaway", "disposable", "fake", "trash", "spam",
                       "guerrilla", "mailinator", "10min", "burner", "anonbox",
                       "jetable", "wegwerf", "einweg", "temporaire", "temporal")

# ---------------------------------------------------------------- i18n
LANGS = ("ar", "en", "fr")
VERDICTS = {
    "ar": {"INVALID": "غير صالح", "DISPOSABLE": "مؤقت / وهمي", "REAL": "حقيقي",
           "LIKELY_REAL": "غالباً حقيقي", "UNCERTAIN": "غير مؤكد",
           "SUSPICIOUS": "مشبوه", "LIKELY_FAKE": "غالباً وهمي"},
    "en": {"INVALID": "INVALID", "DISPOSABLE": "DISPOSABLE / FAKE", "REAL": "REAL",
           "LIKELY_REAL": "LIKELY REAL", "UNCERTAIN": "UNCERTAIN",
           "SUSPICIOUS": "SUSPICIOUS", "LIKELY_FAKE": "LIKELY FAKE"},
    "fr": {"INVALID": "INVALIDE", "DISPOSABLE": "JETABLE / FAUX", "REAL": "RÉEL",
           "LIKELY_REAL": "PROBABLEMENT RÉEL", "UNCERTAIN": "INCERTAIN",
           "SUSPICIOUS": "SUSPECT", "LIKELY_FAKE": "PROBABLEMENT FAUX"},
}
UI = {
 "ar": {
  "tagline": "ذكاء البريد الإلكتروني والتحقق منه — حقيقي أم وهمي؟",
  "checking": "جارٍ فحص", "authenticity": "الأصالة", "deliverability": "قابلية التسليم",
  "confidence": "الثقة", "coverage": "التغطية", "evidence": "الأدلة",
  "details": "التفاصيل", "email": "البريد", "domain": "النطاق", "provider": "المزوّد",
  "verdict": "الحكم", "suggestion": "هل تقصد", "canonical": "الصيغة الموحّدة",
  "domain_age": "عمر النطاق", "registrar": "المسجّل", "years": "سنة", "days": "يوم",
  "present": "موجود", "missing": "غير موجود", "unknown": "غير معروف",
  "public_name": "الاسم العلني (Gravatar)", "public_profile": "الملف العلني",
  "enter_email": "أدخل بريداً إلكترونياً للفحص (أو help للأوامر):",
  "unknown_cmd": "أمر غير معروف. اكتب help لعرض الأوامر.",
  "bye": "إلى اللقاء 🦊", "history_empty": "لا توجد فحوصات سابقة بعد.",
  "history_title": "آخر الفحوصات", "saved_report": "حُفظ التقرير في",
  "batch_done": "انتهى فحص القائمة", "total": "المجموع",
  "limits": "حدود صريحة: NotMe يستعمل الإشارات العلنية فقط. لا يكشف التطبيقات أو الحسابات المفتوحة بالبريد ولا آخر نشاط له — تلك بيانات خاصة لا مصدر علنياً لها، والأدوات التي تدّعيها تستغل صفحات استرجاع كلمة السر. لبريدك أنت: راجع الحسابات المرتبطة من إعدادات حسابك الرسمية.",
  "help": "الأوامر:\n  check <email>     فحص بريد واحد\n  <email>           فحص مباشر بكتابة البريد فقط\n  batch <file>      فحص قائمة بريد (سطر لكل بريد)\n  history           آخر الفحوصات\n  stats             إحصائيات فحوصاتك\n  lang ar|en|fr     تغيير اللغة\n  about             حول الأداة وحدودها\n  exit              خروج",
  "about": "NotMe v{v} — أداة التحقق من البريد الإلكتروني\nالمطوّر: {dev} — {co} — الجزائر © 2026\nالمحركات: الصيغة، تحليل الجزء المحلي، النطاقات المؤقتة والمجانية، كشف الأخطاء الإملائية، DNS حي (MX/SPF/DMARC/DKIM/DNSSEC)، Gravatar العلني، عمر النطاق RDAP.\n{limits}",
  "stats_none": "لا إحصائيات بعد — افحص أول بريد.",
  "file_not_found": "الملف غير موجود", "reading": "جارٍ قراءة القائمة",
 },
 "en": {
  "tagline": "Email intelligence & verification — real or fake?",
  "checking": "Checking", "authenticity": "Authenticity", "deliverability": "Deliverability",
  "confidence": "Confidence", "coverage": "Coverage", "evidence": "Evidence",
  "details": "Details", "email": "Email", "domain": "Domain", "provider": "Provider",
  "verdict": "Verdict", "suggestion": "Did you mean", "canonical": "Canonical form",
  "domain_age": "Domain age", "registrar": "Registrar", "years": "years", "days": "days",
  "present": "present", "missing": "missing", "unknown": "unknown",
  "public_name": "Public name (Gravatar)", "public_profile": "Public profile",
  "enter_email": "Enter an email to check (or help for commands):",
  "unknown_cmd": "Unknown command. Type help.",
  "bye": "Goodbye 🦊", "history_empty": "No previous checks yet.",
  "history_title": "Recent checks", "saved_report": "Report saved to",
  "batch_done": "Batch finished", "total": "Total",
  "limits": "Honest limits: NotMe uses public signals only. It does not reveal which apps/accounts an email is registered in, nor its last activity — that data is private with no public source, and tools claiming it abuse password-reset endpoints. For your own email, review connected accounts in your official account settings.",
  "help": "Commands:\n  check <email>     check one email\n  <email>           check by typing the email only\n  batch <file>      check a list (one email per line)\n  history           recent checks\n  stats             your check statistics\n  lang ar|en|fr     change language\n  about             about & limits\n  exit              quit",
  "about": "NotMe v{v} — Email Verification Tool\nDeveloper: {dev} — {co} — Algeria © 2026\nEngines: syntax, local-part analysis, disposable/free-provider detection, typo detection, live DNS (MX/SPF/DMARC/DKIM/DNSSEC), public Gravatar, RDAP domain age.\n{limits}",
  "stats_none": "No statistics yet — check your first email.",
  "file_not_found": "File not found", "reading": "Reading list",
 },
 "fr": {
  "tagline": "Intelligence et vérification d'e-mail — réel ou faux ?",
  "checking": "Vérification de", "authenticity": "Authenticité", "deliverability": "Délivrabilité",
  "confidence": "Confiance", "coverage": "Couverture", "evidence": "Preuves",
  "details": "Détails", "email": "E-mail", "domain": "Domaine", "provider": "Fournisseur",
  "verdict": "Verdict", "suggestion": "Vouliez-vous dire", "canonical": "Forme canonique",
  "domain_age": "Âge du domaine", "registrar": "Bureau d'enregistrement", "years": "ans", "days": "jours",
  "present": "présent", "missing": "absent", "unknown": "inconnu",
  "public_name": "Nom public (Gravatar)", "public_profile": "Profil public",
  "enter_email": "Entrez un e-mail à vérifier (ou help) :",
  "unknown_cmd": "Commande inconnue. Tapez help.",
  "bye": "Au revoir 🦊", "history_empty": "Aucune vérification précédente.",
  "history_title": "Vérifications récentes", "saved_report": "Rapport enregistré dans",
  "batch_done": "Lot terminé", "total": "Total",
  "limits": "Limites honnêtes : NotMe n'utilise que des signaux publics. Il ne révèle ni les applications/comptes ouverts avec un e-mail, ni sa dernière activité — données privées sans source publique ; les outils qui le prétendent abusent des pages de réinitialisation de mot de passe. Pour votre propre e-mail, consultez les comptes liés dans vos paramètres officiels.",
  "help": "Commandes :\n  check <email>     vérifier un e-mail\n  <email>           vérifier en tapant l'e-mail seul\n  batch <file>      vérifier une liste (un e-mail par ligne)\n  history           vérifications récentes\n  stats             vos statistiques\n  lang ar|en|fr     changer de langue\n  about             à propos et limites\n  exit              quitter",
  "about": "NotMe v{v} — Outil de vérification d'e-mail\nDéveloppeur : {dev} — {co} — Algérie © 2026\nMoteurs : syntaxe, analyse locale, détection jetable/gratuit, fautes de frappe, DNS en direct (MX/SPF/DMARC/DKIM/DNSSEC), Gravatar public, âge RDAP.\n{limits}",
  "stats_none": "Pas encore de statistiques — vérifiez votre premier e-mail.",
  "file_not_found": "Fichier introuvable", "reading": "Lecture de la liste",
 },
}

MSG = {
 "syntax_ok": {"ar": "الصيغة سليمة وفق قواعد البريد", "en": "Syntax is valid", "fr": "Syntaxe valide"},
 "syntax_bad": {"ar": "صيغة غير صالحة: {reason}", "en": "Invalid syntax: {reason}", "fr": "Syntaxe invalide : {reason}"},
 "local_role": {"ar": "عنوان وظيفي عام ({local}@) وليس شخصاً", "en": "Role-based address ({local}@), not a person", "fr": "Adresse de fonction ({local}@), pas une personne"},
 "local_plus": {"ar": "يستعمل وسم +{tag} (عنوان فرعي من نفس الصندوق)", "en": "Uses +{tag} tag (sub-address of the same mailbox)", "fr": "Utilise l'étiquette +{tag} (sous-adresse de la même boîte)"},
 "local_gmail_dots": {"ar": "نقاط Gmail لا تغيّر الصندوق؛ الصيغة الموحّدة {canonical}", "en": "Gmail dots do not change the mailbox; canonical {canonical}", "fr": "Les points Gmail ne changent pas la boîte ; canonique {canonical}"},
 "local_gibberish": {"ar": "الجزء المحلي يبدو عشوائياً مولّداً آلياً", "en": "Local part looks like random generated text", "fr": "La partie locale semble générée aléatoirement"},
 "local_keyboard": {"ar": "الجزء المحلي نمط لوحة مفاتيح ({pattern})", "en": "Local part is a keyboard pattern ({pattern})", "fr": "La partie locale est un motif de clavier ({pattern})"},
 "local_digits": {"ar": "أرقام كثيرة في الجزء المحلي ({ratio}٪)", "en": "Many digits in local part ({ratio}%)", "fr": "Beaucoup de chiffres dans la partie locale ({ratio} %)"},
 "local_short": {"ar": "جزء محلي قصير جداً ({n} أحرف)", "en": "Very short local part ({n} chars)", "fr": "Partie locale très courte ({n} caractères)"},
 "local_name_like": {"ar": "الجزء المحلي يشبه اسم شخص حقيقي", "en": "Local part looks like a real person's name", "fr": "La partie locale ressemble à un nom de personne"},
 "domain_free": {"ar": "مزوّد بريد مجاني معروف ({domain})", "en": "Well-known free mail provider ({domain})", "fr": "Fournisseur gratuit connu ({domain})"},
 "domain_disposable": {"ar": "نطاق بريد مؤقت معروف ({domain}) — يُستعمل للإخفاء والتسجيلات الوهمية", "en": "Known disposable-mail domain ({domain}) — used for hiding and fake signups", "fr": "Domaine d'e-mail jetable connu ({domain}) — utilisé pour se cacher et les faux comptes"},
 "domain_disposable_pattern": {"ar": "اسم النطاق يشبه خدمات البريد المؤقت ({domain})", "en": "Domain name resembles disposable-mail services ({domain})", "fr": "Le nom de domaine ressemble aux services jetables ({domain})"},
 "domain_typo": {"ar": "النطاق يشبه {suggestion} — خطأ إملائي محتمل أو تقليد", "en": "Domain resembles {suggestion} — likely typo or impersonation", "fr": "Le domaine ressemble à {suggestion} — faute probable ou imitation"},
 "domain_unknown_tld": {"ar": "امتداد نطاق غير معروف (.{tld})", "en": "Unknown domain extension (.{tld})", "fr": "Extension de domaine inconnue (.{tld})"},
 "domain_subdomain": {"ar": "نطاق فرعي عميق ({domain})", "en": "Deep subdomain ({domain})", "fr": "Sous-domaine profond ({domain})"},
 "domain_custom": {"ar": "نطاق خاص (شركة/مؤسسة على الأرجح)", "en": "Custom domain (likely a company/organization)", "fr": "Domaine personnalisé (probablement une entreprise/organisation)"},
 "dns_mx": {"ar": "خوادم بريد MX موجودة ({count}) — {provider}", "en": "MX mail servers present ({count}) — {provider}", "fr": "Serveurs MX présents ({count}) — {provider}"},
 "dns_no_mx": {"ar": "لا خوادم بريد MX — النطاق لا يستقبل البريد", "en": "No MX records — domain cannot receive mail", "fr": "Aucun MX — le domaine ne peut pas recevoir d'e-mail"},
 "dns_no_mx_a": {"ar": "لا MX لكن يوجد سجل A (تسليم ضمني ضعيف)", "en": "No MX but an A record exists (weak implicit delivery)", "fr": "Pas de MX mais un enregistrement A (livraison implicite faible)"},
 "dns_nxdomain": {"ar": "النطاق غير موجود أصلاً في DNS", "en": "Domain does not exist in DNS", "fr": "Le domaine n'existe pas dans le DNS"},
 "dns_spf_strict": {"ar": "SPF صارم (-all) — حماية قوية ضد الانتحال", "en": "Strict SPF (-all) — strong anti-spoofing", "fr": "SPF strict (-all) — forte protection anti-usurpation"},
 "dns_spf_soft": {"ar": "SPF موجود (~all)", "en": "SPF present (~all)", "fr": "SPF présent (~all)"},
 "dns_spf_neutral": {"ar": "SPF ضعيف (?all/+all)", "en": "Weak SPF (?all/+all)", "fr": "SPF faible (?all/+all)"},
 "dns_spf_missing": {"ar": "لا سجل SPF", "en": "No SPF record", "fr": "Aucun enregistrement SPF"},
 "dns_dmarc_reject": {"ar": "DMARC صارم (p=reject)", "en": "Strict DMARC (p=reject)", "fr": "DMARC strict (p=reject)"},
 "dns_dmarc_quarantine": {"ar": "DMARC موجود (p=quarantine)", "en": "DMARC present (p=quarantine)", "fr": "DMARC présent (p=quarantine)"},
 "dns_dmarc_none": {"ar": "DMARC للمراقبة فقط (p=none)", "en": "DMARC monitoring only (p=none)", "fr": "DMARC en surveillance seulement (p=none)"},
 "dns_dmarc_missing": {"ar": "لا سجل DMARC", "en": "No DMARC record", "fr": "Aucun enregistrement DMARC"},
 "dns_dkim": {"ar": "DKIM موجود (المحدّد {selector})", "en": "DKIM present (selector {selector})", "fr": "DKIM présent (sélecteur {selector})"},
 "dns_dkim_missing": {"ar": "لم يُعثر على DKIM بالمحدّدات الشائعة", "en": "No DKIM found with common selectors", "fr": "Aucun DKIM avec les sélecteurs courants"},
 "dns_dnssec": {"ar": "DNSSEC مفعّل", "en": "DNSSEC enabled", "fr": "DNSSEC activé"},
 "dns_unavailable": {"ar": "تعذّر فحص DNS (لا اتصال؟) — النتيجة جزئية", "en": "DNS check unavailable (no connection?) — partial result", "fr": "Vérification DNS indisponible (pas de connexion ?) — résultat partiel"},
 "gravatar_found": {"ar": "يوجد حساب Gravatar علني مرتبط بهذا البريد — إشارة بشرية قوية", "en": "A public Gravatar account is linked to this email — strong human signal", "fr": "Un compte Gravatar public est lié à cet e-mail — fort signal humain"},
 "gravatar_missing": {"ar": "لا Gravatar علني (طبيعي لمعظم الناس)", "en": "No public Gravatar (normal for most people)", "fr": "Pas de Gravatar public (normal pour la plupart)"},
 "gravatar_unavailable": {"ar": "تعذّر فحص Gravatar", "en": "Gravatar check unavailable", "fr": "Vérification Gravatar indisponible"},
 "rdap_age": {"ar": "عمر النطاق {years} سنة (سُجّل {date})", "en": "Domain age {years} years (registered {date})", "fr": "Âge du domaine {years} ans (enregistré le {date})"},
 "rdap_new": {"ar": "نطاق جديد جداً ({days} يوم) — علامة خطر", "en": "Very new domain ({days} days) — risk sign", "fr": "Domaine très récent ({days} jours) — signe de risque"},
 "rdap_unavailable": {"ar": "عمر النطاق غير متاح علنياً (RDAP)", "en": "Domain age not publicly available (RDAP)", "fr": "Âge du domaine non disponible publiquement (RDAP)"},
}

# ---------------------------------------------------------------- helpers
_dns_cache = {}

def http_get(url, timeout=8, accept=None):
    req = urllib.request.Request(url, headers={"User-Agent": UA,
                                                "Accept": accept or "*/*"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status, r.read()

def doh(name, rtype):
    """DNS-over-HTTPS query. Returns dict or None on failure."""
    key = (name.lower(), rtype)
    if key in _dns_cache:
        return _dns_cache[key]
    q = urllib.parse.urlencode({"name": name, "type": rtype})
    for base in ("https://dns.google/resolve?", "https://cloudflare-dns.com/dns-query?"):
        try:
            _, body = http_get(base + q, accept="application/dns-json")
            data = json.loads(body.decode("utf-8", "replace"))
            _dns_cache[key] = data
            return data
        except Exception:
            continue
    _dns_cache[key] = None
    return None

def dns_answers(data, rtype_num=None):
    if not data:
        return []
    out = []
    for a in data.get("Answer", []) or []:
        if rtype_num is None or a.get("type") == rtype_num:
            out.append(a.get("data", ""))
    return out

def txt_records(name):
    data = doh(name, "TXT")
    recs = []
    for raw in dns_answers(data, 16):
        # TXT data arrives as quoted chunks: "part1" "part2"
        parts = re.findall(r'"([^"]*)"', raw)
        recs.append("".join(parts) if parts else raw.strip('"'))
    return recs, data

def levenshtein(a, b):
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if abs(la - lb) > 2:
        return 99
    prev = list(range(lb + 1))
    for i in range(1, la + 1):
        cur = [i] + [0] * lb
        for j in range(1, lb + 1):
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1,
                         prev[j - 1] + (0 if a[i - 1] == b[j - 1] else 1))
        prev = cur
    return prev[lb]

def shannon_entropy(s):
    if not s:
        return 0.0
    freq = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())

class Finding:
    __slots__ = ("code", "kind", "points", "params")
    def __init__(self, code, kind, points, **params):
        self.code, self.kind, self.points, self.params = code, kind, points, params
    def text(self, lang):
        tpl = MSG.get(self.code, {}).get(lang) or MSG.get(self.code, {}).get("en", self.code)
        try:
            return tpl.format(**self.params)
        except Exception:
            return tpl
    def to_dict(self, lang):
        return {"code": self.code, "kind": self.kind, "points": self.points,
                "text": self.text(lang), "params": self.params}

# ---------------------------------------------------------------- engines
LOCAL_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+/=?^_`{|}~.-]+$")
LABEL_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$")

def parse_email(email):
    """Returns (local, domain, error_reason or None)."""
    email = (email or "").strip()
    if not email or len(email) > 254:
        return None, None, "empty/too long"
    if email.count("@") != 1:
        return None, None, "must contain exactly one @"
    local, domain = email.rsplit("@", 1)
    domain = domain.lower().rstrip(".")
    if not local or len(local) > 64:
        return None, None, "local part empty/too long"
    if local.startswith(".") or local.endswith(".") or ".." in local:
        return None, None, "bad dots in local part"
    if not LOCAL_RE.match(local):
        return None, None, "illegal characters in local part"
    if not domain or len(domain) > 253 or "." not in domain:
        return None, None, "bad domain"
    labels = domain.split(".")
    for lab in labels:
        if not lab or len(lab) > 63 or not LABEL_RE.match(lab):
            return None, None, "bad domain label: " + lab
    tld = labels[-1]
    if len(tld) < 2 or not (tld.isalpha() or tld.startswith("xn--")):
        return None, None, "bad TLD"
    return local, domain, None

KEYBOARD_PATTERNS = ("qwerty", "qwertz", "azerty", "asdf", "zxcv", "1234", "12345",
                     "123456", "abcd", "aaaa", "0000", "1111", "test", "fake",
                     "spam", "temp", "user", "admin123", "password")

def engine_local(local, domain):
    findings, details = [], {}
    low = local.lower()
    base = low.split("+")[0]
    if "+" in low:
        tag = low.split("+", 1)[1]
        details["plus_tag"] = tag
        findings.append(Finding("local_plus", "info", 0, tag=tag))
    if base in ROLE_LOCALS:
        details["role_based"] = True
        findings.append(Finding("local_role", "bad", -18, local=base))
    if domain in ("gmail.com", "googlemail.com") and "." in base:
        canonical = base.replace(".", "") + "@gmail.com"
        details["canonical"] = canonical
        findings.append(Finding("local_gmail_dots", "info", 0, canonical=canonical))
    letters = [c for c in base if c.isalpha()]
    digits = [c for c in base if c.isdigit()]
    if base and len(digits) / max(len(base), 1) >= 0.4 and len(digits) >= 4:
        findings.append(Finding("local_digits", "bad", -10,
                                ratio=int(100 * len(digits) / len(base))))
    for pat in KEYBOARD_PATTERNS:
        if pat in base and base not in ROLE_LOCALS:
            findings.append(Finding("local_keyboard", "bad", -14, pattern=pat))
            break
    vowels = sum(1 for c in letters if c in "aeiouy")
    vowel_ratio = vowels / len(letters) if letters else 0
    ent = shannon_entropy(base)
    details["entropy"] = round(ent, 2)
    if len(base) >= 8 and letters and (vowel_ratio < 0.12 or ent > 3.6) \
            and not re.search(r"[._-]", base):
        findings.append(Finding("local_gibberish", "bad", -16))
    if len(base) <= 2:
        findings.append(Finding("local_short", "bad", -6, n=len(base)))
    if re.match(r"^[a-z]{2,}([._-][a-z]{2,})+$", base) and base not in ROLE_LOCALS:
        findings.append(Finding("local_name_like", "good", 10))
    elif re.match(r"^[a-z]{4,}$", base) and base not in ROLE_LOCALS and 0.25 <= vowel_ratio <= 0.6:
        findings.append(Finding("local_name_like", "good", 6))
    return findings, details

def engine_domain(domain):
    findings, details = [], {}
    labels = domain.split(".")
    tld = labels[-1]
    details["tld"] = tld
    if domain in DISPOSABLE:
        details["disposable"] = True
        findings.append(Finding("domain_disposable", "bad", -70, domain=domain))
        return findings, details
    if domain in FREE_PROVIDERS:
        details["free_provider"] = True
        findings.append(Finding("domain_free", "good", 12, domain=domain))
    else:
        details["custom_domain"] = True
        # disposable pattern heuristic (only for unknown custom domains)
        core = labels[-2] if len(labels) >= 2 else domain
        if any(k in core for k in DISPOSABLE_KEYWORDS):
            details["disposable_pattern"] = True
            findings.append(Finding("domain_disposable_pattern", "bad", -30, domain=domain))
        # typo / impersonation of a popular provider
        best, best_d = None, 99
        for pop in POPULAR_DOMAINS:
            d = levenshtein(domain, pop)
            if d < best_d:
                best, best_d = pop, d
        if best and 1 <= best_d <= 2:
            details["typo_suggestion"] = best
            findings.append(Finding("domain_typo", "bad", -35, suggestion=best))
        # v1.01: a typo/impersonation or disposable-pattern domain must not
        # also collect the "+6 custom company domain" bonus (contradiction).
        if not details.get("typo_suggestion") and not details.get("disposable_pattern"):
            findings.append(Finding("domain_custom", "good", 6))
    if tld not in KNOWN_TLDS and not tld.startswith("xn--"):
        findings.append(Finding("domain_unknown_tld", "bad", -15, tld=tld))
    if len(labels) >= 4:
        findings.append(Finding("domain_subdomain", "bad", -8, domain=domain))
    return findings, details

def mx_provider(mx_hosts):
    joined = " ".join(mx_hosts).lower()
    for needle, name in MX_PROVIDERS:
        if needle in joined:
            return name
    return mx_hosts[0] if mx_hosts else "unknown"

def engine_dns(domain):
    """Returns (findings, details, completed_bool, deliverability_points)."""
    findings, details = [], {}
    mx_data = doh(domain, "MX")
    if mx_data is None:
        findings.append(Finding("dns_unavailable", "info", 0))
        return findings, details, False, 0
    if mx_data.get("Status") == 3:  # NXDOMAIN
        details["nxdomain"] = True
        findings.append(Finding("dns_nxdomain", "bad", -60))
        return findings, details, True, 0
    deliver = 0
    mx_raw = dns_answers(mx_data, 15)
    mx_hosts = []
    for raw in mx_raw:
        parts = raw.strip().split()
        host = parts[-1].rstrip(".").lower() if parts else ""
        if host and host != ".":
            mx_hosts.append(host)
    details["mx"] = mx_hosts
    if mx_hosts:
        provider = mx_provider(mx_hosts)
        details["mx_provider"] = provider
        deliver += 50
        findings.append(Finding("dns_mx", "good", 22, count=len(mx_hosts), provider=provider))
    else:
        a_data = doh(domain, "A")
        a_recs = dns_answers(a_data, 1) if a_data else []
        details["a_records"] = a_recs
        if a_recs:
            deliver += 15
            findings.append(Finding("dns_no_mx_a", "bad", -25))
        else:
            findings.append(Finding("dns_no_mx", "bad", -45))
    if mx_data.get("AD"):
        details["dnssec"] = True
        findings.append(Finding("dns_dnssec", "good", 3))
    # SPF
    txts, _ = txt_records(domain)
    spf = next((t for t in txts if t.lower().startswith("v=spf1")), None)
    details["spf"] = spf
    if spf:
        low = spf.lower()
        if "redirect=" in low:
            deliver += 12
            findings.append(Finding("dns_spf_soft", "good", 6))
        elif "-all" in low:
            deliver += 15
            findings.append(Finding("dns_spf_strict", "good", 8))
        elif "~all" in low:
            deliver += 12
            findings.append(Finding("dns_spf_soft", "good", 6))
        else:
            deliver += 6
            findings.append(Finding("dns_spf_neutral", "info", 2))
    else:
        findings.append(Finding("dns_spf_missing", "bad", -6))
    # DMARC
    dmarc_txts, _ = txt_records("_dmarc." + domain)
    dmarc = next((t for t in dmarc_txts if t.lower().startswith("v=dmarc1")), None)
    details["dmarc"] = dmarc
    if dmarc:
        m = re.search(r"p\s*=\s*(reject|quarantine|none)", dmarc.lower())
        policy = m.group(1) if m else "none"
        details["dmarc_policy"] = policy
        if policy == "reject":
            deliver += 15
            findings.append(Finding("dns_dmarc_reject", "good", 8))
        elif policy == "quarantine":
            deliver += 12
            findings.append(Finding("dns_dmarc_quarantine", "good", 6))
        else:
            deliver += 6
            findings.append(Finding("dns_dmarc_none", "info", 3))
    else:
        findings.append(Finding("dns_dmarc_missing", "bad", -6))
    # DKIM (common selectors, public DNS)
    found_sel = None
    for sel in DKIM_SELECTORS:
        recs, _ = txt_records(sel + "._domainkey." + domain)
        if any("v=dkim1" in r.lower() or "k=rsa" in r.lower() or "p=" in r.lower()
               for r in recs):
            found_sel = sel
            break
    details["dkim_selector"] = found_sel
    if found_sel:
        deliver += 10
        findings.append(Finding("dns_dkim", "good", 6, selector=found_sel))
    else:
        findings.append(Finding("dns_dkim_missing", "info", -2))
    # A record presence adds a little deliverability confidence
    if mx_hosts:
        a_data = doh(domain, "A")
        if a_data and dns_answers(a_data, 1):
            deliver += 10
            details["a_records"] = dns_answers(a_data, 1)
    return findings, details, True, min(deliver, 100)

def engine_gravatar(email):
    findings, details = [], {}
    digest = hashlib.md5(email.strip().lower().encode("utf-8")).hexdigest()
    details["gravatar_hash"] = digest
    try:
        status, _ = http_get("https://www.gravatar.com/avatar/%s?d=404&s=80" % digest)
        exists = (status == 200)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            exists = False
        else:
            findings.append(Finding("gravatar_unavailable", "info", 0))
            return findings, details, False
    except Exception:
        findings.append(Finding("gravatar_unavailable", "info", 0))
        return findings, details, False
    details["gravatar"] = exists
    if exists:
        details["gravatar_url"] = "https://www.gravatar.com/avatar/" + digest
        findings.append(Finding("gravatar_found", "good", 18))
        # public profile JSON (only what the owner published)
        try:
            _, body = http_get("https://www.gravatar.com/%s.json" % digest)
            entry = (json.loads(body.decode("utf-8", "replace"))
                     .get("entry") or [{}])[0]
            if entry.get("displayName"):
                details["public_name"] = entry["displayName"]
            if entry.get("profileUrl"):
                details["public_profile"] = entry["profileUrl"]
            if entry.get("currentLocation"):
                details["public_location"] = entry["currentLocation"]
        except Exception:
            pass
    else:
        findings.append(Finding("gravatar_missing", "info", 0))
    return findings, details, True

def engine_rdap(domain):
    findings, details = [], {}
    try:
        _, body = http_get("https://rdap.org/domain/" + urllib.parse.quote(domain))
        data = json.loads(body.decode("utf-8", "replace"))
    except Exception:
        findings.append(Finding("rdap_unavailable", "info", 0))
        return findings, details, False
    reg_date = None
    for ev in data.get("events", []) or []:
        if ev.get("eventAction") == "registration":
            reg_date = ev.get("eventDate")
            break
    registrar = None
    for ent in data.get("entities", []) or []:
        if "registrar" in (ent.get("roles") or []):
            for item in (ent.get("vcardArray") or [None, []])[1]:
                if item and item[0] == "fn":
                    registrar = item[3]
                    break
    if registrar:
        details["registrar"] = registrar
    if not reg_date:
        findings.append(Finding("rdap_unavailable", "info", 0))
        return findings, details, False
    try:
        dt = datetime.fromisoformat(reg_date.replace("Z", "+00:00"))
        days = (datetime.now(timezone.utc) - dt).days
    except Exception:
        findings.append(Finding("rdap_unavailable", "info", 0))
        return findings, details, False
    details["domain_registered"] = reg_date[:10]
    details["domain_age_days"] = days
    years = round(days / 365.25, 1)
    if days < 90:
        findings.append(Finding("rdap_new", "bad", -25, days=days))
    elif days < 365:
        findings.append(Finding("rdap_age", "info", 2, years=years, date=reg_date[:10]))
    elif days < 365 * 3:
        findings.append(Finding("rdap_age", "good", 6, years=years, date=reg_date[:10]))
    else:
        findings.append(Finding("rdap_age", "good", 10, years=years, date=reg_date[:10]))
    return findings, details, True

def check_email(email, lang="ar", online=True):
    """Full check. Returns result dict."""
    email = (email or "").strip()
    result = {"email": email, "lang": lang, "version": VERSION,
              "checked_at": datetime.now(timezone.utc).isoformat(),
              "findings": [], "details": {}}
    local, domain, err = parse_email(email)
    if err:
        result["findings"].append(Finding("syntax_bad", "bad", -100, reason=err))
        result.update(score=0, verdict="INVALID", deliverability=0,
                      confidence=100, coverage=100)
        return result
    result["local"], result["domain"] = local, domain
    findings = [Finding("syntax_ok", "good", 5)]
    details = {}
    f, d = engine_local(local, domain); findings += f; details.update(d)
    f, d = engine_domain(domain); findings += f; details.update(d)
    engines_total, engines_done = 3, 3  # syntax, local, domain always run
    deliverability = 0
    if details.get("disposable"):
        # no need to burn network calls on a known disposable domain
        engines_total = 3
    elif online:
        engines_total = 6
        f, d, done, deliverability = engine_dns(domain)
        findings += f; details.update(d); engines_done += 1 if done else 0
        f, d, done = engine_gravatar(email)
        findings += f; details.update(d); engines_done += 1 if done else 0
        if not details.get("free_provider"):
            f, d, done = engine_rdap(domain)
            findings += f; details.update(d); engines_done += 1 if done else 0
        else:
            engines_total = 5  # RDAP age is meaningless for gmail.com etc.
    result["findings"] = findings
    result["details"] = details
    result["deliverability"] = deliverability
    # ---- scoring: base 45 + evidence points, clamped 0..100
    score = 45 + sum(f.points for f in findings)
    if details.get("disposable"):
        score = min(score, 8)
    if details.get("nxdomain"):
        score = min(score, 5)
    if details.get("typo_suggestion"):
        score = min(score, 35)
    score = max(0, min(100, score))
    result["score"] = score
    if details.get("disposable"):
        verdict = "DISPOSABLE"
    elif score >= 80:
        verdict = "REAL"
    elif score >= 62:
        verdict = "LIKELY_REAL"
    elif score >= 45:
        verdict = "UNCERTAIN"
    elif score >= 28:
        verdict = "SUSPICIOUS"
    else:
        verdict = "LIKELY_FAKE"
    result["verdict"] = verdict
    coverage = int(round(100 * engines_done / max(engines_total, 1)))
    result["coverage"] = coverage
    # confidence: coverage weighted by evidence strength
    strength = min(100, sum(abs(f.points) for f in findings))
    # v1.01: public signals can never justify 100% confidence.
    result["confidence"] = min(95, int(round(0.6 * coverage + 0.4 * strength)))
    return result

def result_to_json(result):
    lang = result.get("lang", "ar")
    out = {k: v for k, v in result.items() if k != "findings"}
    out["findings"] = [f.to_dict(lang) for f in result["findings"]]
    out["verdict_label"] = VERDICTS[lang][result["verdict"]]
    return out

# ---------------------------------------------------------------- history
def db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""CREATE TABLE IF NOT EXISTS checks(
        id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, email TEXT, domain TEXT,
        score INTEGER, verdict TEXT, deliverability INTEGER,
        confidence INTEGER, coverage INTEGER, json TEXT)""")
    return conn

def save_history(result):
    try:
        conn = db()
        conn.execute(
            "INSERT INTO checks(ts,email,domain,score,verdict,deliverability,"
            "confidence,coverage,json) VALUES(?,?,?,?,?,?,?,?,?)",
            (result["checked_at"], result["email"], result.get("domain", ""),
             result["score"], result["verdict"], result["deliverability"],
             result["confidence"], result["coverage"],
             json.dumps(result_to_json(result), ensure_ascii=False)))
        conn.commit(); conn.close()
    except Exception:
        pass

def load_history(limit=15):
    try:
        conn = db()
        rows = conn.execute(
            "SELECT ts,email,score,verdict FROM checks ORDER BY id DESC LIMIT ?",
            (limit,)).fetchall()
        conn.close()
        return rows
    except Exception:
        return []

def load_stats():
    try:
        conn = db()
        total = conn.execute("SELECT COUNT(*) FROM checks").fetchone()[0]
        by_verdict = conn.execute(
            "SELECT verdict,COUNT(*) FROM checks GROUP BY verdict").fetchall()
        avg = conn.execute("SELECT AVG(score) FROM checks").fetchone()[0]
        conn.close()
        return total, by_verdict, (round(avg, 1) if avg is not None else None)
    except Exception:
        return 0, [], None

# ---------------------------------------------------------------- rendering
BANNER = r"""
███╗   ██╗ ██████╗ ████████╗███╗   ███╗███████╗
████╗  ██║██╔═══██╗╚══██╔══╝████╗ ████║██╔════╝
██╔██╗ ██║██║   ██║   ██║   ██╔████╔██║█████╗
██║╚██╗██║██║   ██║   ██║   ██║╚██╔╝██║██╔══╝
██║ ╚████║╚██████╔╝   ██║   ██║ ╚═╝ ██║███████╗
╚═╝  ╚═══╝ ╚═════╝    ╚═╝   ╚═╝     ╚═╝╚══════╝
"""

def verdict_color(verdict):
    return {"REAL": C.G, "LIKELY_REAL": C.G, "UNCERTAIN": C.Y,
            "SUSPICIOUS": C.Y, "LIKELY_FAKE": C.R, "DISPOSABLE": C.R,
            "INVALID": C.R}.get(verdict, C.W)

def score_bar(score, width=24):
    filled = int(round(width * score / 100))
    return "█" * filled + "░" * (width - filled)

def render_console(result, lang):
    ui = UI[lang]
    pre = RLM if lang == "ar" else ""
    vc = verdict_color(result["verdict"])
    lines = []
    lines.append("")
    lines.append(pre + C.BOLD + ui["email"] + ": " + C.END + result["email"])
    label = VERDICTS[lang][result["verdict"]]
    lines.append(pre + C.BOLD + ui["verdict"] + ": " + vc + C.BOLD + label +
                 C.END + "   " + vc + score_bar(result["score"]) + C.END +
                 "  %d/100" % result["score"])
    lines.append(pre + "%s: %d/100   %s: %d%%   %s: %d%%" % (
        ui["deliverability"], result["deliverability"],
        ui["confidence"], result["confidence"],
        ui["coverage"], result["coverage"]))
    d = result["details"]
    if d.get("typo_suggestion"):
        local = result.get("local", "")
        lines.append(pre + C.Y + ui["suggestion"] + ": " + local + "@" +
                     d["typo_suggestion"] + " ?" + C.END)
    if d.get("canonical"):
        lines.append(pre + ui["canonical"] + ": " + d["canonical"])
    lines.append("")
    lines.append(pre + C.BOLD + ui["evidence"] + ":" + C.END)
    for f in result["findings"]:
        if f.kind == "good":
            mark, col = "✔", C.G
        elif f.kind == "bad":
            mark, col = "✘", C.R
        else:
            mark, col = "•", C.CY
        pts = (" %+d" % f.points) if f.points else ""
        lines.append(pre + "  " + col + mark + C.END + " " + f.text(lang) +
                     C.DIM + pts + C.END)
    lines.append("")
    lines.append(pre + C.BOLD + ui["details"] + ":" + C.END)
    def row(k, v):
        if v not in (None, "", []):
            lines.append(pre + "  " + k + ": " + str(v))
    row(ui["domain"], result.get("domain"))
    row(ui["provider"], d.get("mx_provider"))
    row("MX", ", ".join(d.get("mx") or []))
    if "spf" in d:
        row("SPF", ui["present"] if d.get("spf") else ui["missing"])
    if "dmarc" in d:
        row("DMARC", d.get("dmarc_policy") or ui["missing"])
    if "dkim_selector" in d:
        row("DKIM", d.get("dkim_selector") or ui["missing"])
    if "gravatar" in d:
        row("Gravatar", ui["present"] if d.get("gravatar") else ui["missing"])
    row(ui["public_name"], d.get("public_name"))
    row(ui["public_profile"], d.get("public_profile"))
    if d.get("domain_age_days") is not None:
        row(ui["domain_age"], "%s %s (%s)" % (
            round(d["domain_age_days"] / 365.25, 1), ui["years"],
            d.get("domain_registered", "")))
    row(ui["registrar"], d.get("registrar"))
    lines.append("")
    return "\n".join(lines)

def render_html(result, lang):
    ui = UI[lang]
    rtl = 'dir="rtl" lang="ar"' if lang == "ar" else 'dir="ltr" lang="%s"' % lang
    vc = {"REAL": "#2ecc71", "LIKELY_REAL": "#2ecc71", "UNCERTAIN": "#f1c40f",
          "SUSPICIOUS": "#e67e22", "LIKELY_FAKE": "#e74c3c",
          "DISPOSABLE": "#e74c3c", "INVALID": "#e74c3c"}[result["verdict"]]
    rows = ""
    for f in result["findings"]:
        col = {"good": "#2ecc71", "bad": "#e74c3c", "info": "#5dade2"}[f.kind]
        mark = {"good": "✔", "bad": "✘", "info": "•"}[f.kind]
        pts = (" %+d" % f.points) if f.points else ""
        rows += ('<tr><td style="color:%s;font-size:18px">%s</td><td>%s</td>'
                 '<td style="color:#888">%s</td></tr>') % (col, mark, f.text(lang), pts)
    d = result["details"]
    det = ""
    for k, v in [(ui["domain"], result.get("domain")),
                 (ui["provider"], d.get("mx_provider")),
                 ("MX", ", ".join(d.get("mx") or [])),
                 ("SPF", d.get("spf")), ("DMARC", d.get("dmarc")),
                 ("DKIM", d.get("dkim_selector")),
                 (ui["public_name"], d.get("public_name")),
                 (ui["public_profile"], d.get("public_profile")),
                 (ui["registrar"], d.get("registrar"))]:
        if v:
            det += "<tr><td><b>%s</b></td><td>%s</td></tr>" % (k, v)
    html = """<!DOCTYPE html><html %%RTL%%><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>NotMe — %%EMAIL%%</title><style>
body{background:#0d0d0f;color:#eee;font-family:system-ui,sans-serif;margin:0;padding:20px}
.card{max-width:760px;margin:auto;background:#16161a;border:1px solid #2a2a30;
border-radius:16px;padding:24px;box-shadow:0 8px 40px rgba(0,0,0,.6)}
h1{color:#e74c3c;margin:0 0 4px;letter-spacing:2px}
.sub{color:#999;margin-bottom:18px}
.verdict{font-size:26px;font-weight:800;color:%%VC%%}
.bar{height:14px;background:#26262c;border-radius:8px;overflow:hidden;margin:10px 0}
.fill{height:100%%;width:%%SCORE%%;background:%%VC%%}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px;margin:16px 0}
.box{background:#1d1d22;border-radius:12px;padding:12px;text-align:center}
.box b{font-size:22px;display:block}
table{width:100%%;border-collapse:collapse;margin-top:10px}
td{padding:7px 8px;border-bottom:1px solid #26262c;vertical-align:top}
.foot{color:#777;font-size:12px;margin-top:20px;line-height:1.7}
</style></head><body><div class="card">
<h1>NOTME</h1><div class="sub">%%TAGLINE%%</div>
<div>%%EMAIL_LBL%%: <b>%%EMAIL%%</b></div>
<div class="verdict">%%VERDICT%%</div>
<div class="bar"><div class="fill"></div></div>
<div class="grid">
<div class="box"><b>%%SCORE%%/100</b>%%AUTH%%</div>
<div class="box"><b>%%DELIV%%/100</b>%%DELIV_LBL%%</div>
<div class="box"><b>%%CONF%%%%</b>%%CONF_LBL%%</div>
<div class="box"><b>%%COV%%%%</b>%%COV_LBL%%</div>
</div>
<h3>%%EVIDENCE%%</h3><table>%%ROWS%%</table>
<h3>%%DETAILS%%</h3><table>%%DET%%</table>
<div class="foot">%%LIMITS%%<br>NotMe v%%VER%% — %%DEV%% — %%CO%% © 2026<br>%%DATE%%</div>
</div></body></html>"""
    repl = {"%%RTL%%": rtl, "%%EMAIL%%": result["email"], "%%VC%%": vc,
            "%%SCORE%%": str(result["score"]), "%%TAGLINE%%": ui["tagline"],
            "%%EMAIL_LBL%%": ui["email"],
            "%%VERDICT%%": VERDICTS[lang][result["verdict"]],
            "%%AUTH%%": ui["authenticity"],
            "%%DELIV%%": str(result["deliverability"]),
            "%%DELIV_LBL%%": ui["deliverability"],
            "%%CONF%%": str(result["confidence"]), "%%CONF_LBL%%": ui["confidence"],
            "%%COV%%": str(result["coverage"]), "%%COV_LBL%%": ui["coverage"],
            "%%EVIDENCE%%": ui["evidence"], "%%ROWS%%": rows,
            "%%DETAILS%%": ui["details"], "%%DET%%": det,
            "%%LIMITS%%": ui["limits"], "%%VER%%": VERSION,
            "%%DEV%%": DEVELOPER, "%%CO%%": COMPANY,
            "%%DATE%%": result["checked_at"]}
    for k, v in repl.items():
        html = html.replace(k, str(v))
    return html

def save_reports(result, lang):
    os.makedirs(REPORTS_DIR, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    safe = re.sub(r"[^A-Za-z0-9@._-]", "_", result["email"])
    base = os.path.join(REPORTS_DIR, "%s-%s" % (safe, stamp))
    with open(base + ".json", "w", encoding="utf-8") as fh:
        json.dump(result_to_json(result), fh, ensure_ascii=False, indent=2)
    with open(base + ".html", "w", encoding="utf-8") as fh:
        fh.write(render_html(result, lang))
    return base + ".html"

# ---------------------------------------------------------------- app
def load_lang():
    try:
        with open(LANG_FILE, encoding="utf-8") as fh:
            lang = fh.read().strip()
        if lang in LANGS:
            return lang
    except Exception:
        pass
    return "ar"

def save_lang(lang):
    try:
        with open(LANG_FILE, "w", encoding="utf-8") as fh:
            fh.write(lang)
    except Exception:
        pass

def print_banner(lang):
    pre = RLM if lang == "ar" else ""
    print(C.R + C.BOLD + BANNER + C.END)
    print(pre + C.BOLD + "NotMe v" + VERSION + C.END + " — " + UI[lang]["tagline"])
    print(pre + C.DIM + DEVELOPER + " — " + COMPANY + " — Algeria © 2026" + C.END)
    print(pre + C.DIM + UI[lang]["limits"] + C.END)
    print()

def do_check(email, lang, save=True):
    pre = RLM if lang == "ar" else ""
    print(pre + C.CY + UI[lang]["checking"] + " " + email + " ..." + C.END)
    t0 = time.time()
    result = check_email(email, lang)
    print(render_console(result, lang))
    save_history(result)
    if save:
        path = save_reports(result, lang)
        print(pre + C.DIM + UI[lang]["saved_report"] + " " + path +
              "  (%.1fs)" % (time.time() - t0) + C.END)
    return result

def do_batch(path, lang):
    pre = RLM if lang == "ar" else ""
    if not os.path.isfile(path):
        print(pre + C.R + UI[lang]["file_not_found"] + ": " + path + C.END)
        return
    with open(path, encoding="utf-8", errors="replace") as fh:
        emails = [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]
    print(pre + UI[lang]["reading"] + ": %d" % len(emails))
    results = []
    for em in emails:
        r = check_email(em, lang)
        save_history(r)
        results.append(r)
        vc = verdict_color(r["verdict"])
        print("  %-42s %s%3d/100  %s%s" % (em, vc, r["score"],
              VERDICTS[lang][r["verdict"]], C.END))
    os.makedirs(REPORTS_DIR, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    csv_path = os.path.join(REPORTS_DIR, "batch-%s.csv" % stamp)
    with open(csv_path, "w", encoding="utf-8") as fh:
        fh.write("email,score,verdict,deliverability,confidence,coverage\n")
        for r in results:
            fh.write("%s,%d,%s,%d,%d,%d\n" % (
                r["email"], r["score"], r["verdict"], r["deliverability"],
                r["confidence"], r["coverage"]))
    counts = {}
    for r in results:
        counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1
    print(pre + C.BOLD + UI[lang]["batch_done"] + " — " + UI[lang]["total"] +
          ": %d" % len(results) + C.END)
    for verdict, n in sorted(counts.items(), key=lambda x: -x[1]):
        print(pre + "  " + VERDICTS[lang][verdict] + ": " + str(n))
    print(pre + C.DIM + UI[lang]["saved_report"] + " " + csv_path + C.END)

def do_history(lang):
    pre = RLM if lang == "ar" else ""
    rows = load_history()
    if not rows:
        print(pre + UI[lang]["history_empty"])
        return
    print(pre + C.BOLD + UI[lang]["history_title"] + ":" + C.END)
    for ts, email, score, verdict in rows:
        vc = verdict_color(verdict)
        print("  %s  %-42s %s%3d/100  %s%s" % (
            ts[:16].replace("T", " "), email, vc, score,
            VERDICTS[lang].get(verdict, verdict), C.END))

def do_stats(lang):
    pre = RLM if lang == "ar" else ""
    total, by_verdict, avg = load_stats()
    if not total:
        print(pre + UI[lang]["stats_none"])
        return
    print(pre + C.BOLD + UI[lang]["total"] + ": %d" % total +
          "   " + UI[lang]["authenticity"] + " Ø: %s" % avg + C.END)
    for verdict, n in sorted(by_verdict, key=lambda x: -x[1]):
        print(pre + "  " + VERDICTS[lang].get(verdict, verdict) + ": " + str(n))

def console(lang):
    print_banner(lang)
    pre = RLM if lang == "ar" else ""
    print(pre + UI[lang]["enter_email"])
    while True:
        try:
            line = input(C.R + C.BOLD + "NotMe > " + C.END).strip()
        except (EOFError, KeyboardInterrupt):
            print()
            print((RLM if lang == "ar" else "") + UI[lang]["bye"])
            return
        if not line:
            continue
        pre = RLM if lang == "ar" else ""
        parts = line.split(None, 1)
        cmd = parts[0].lower()
        arg = parts[1].strip() if len(parts) > 1 else ""
        if cmd in ("exit", "quit", "q"):
            print(pre + UI[lang]["bye"])
            return
        elif cmd == "help":
            print(pre + UI[lang]["help"])
        elif cmd == "about":
            print(pre + UI[lang]["about"].format(
                v=VERSION, dev=DEVELOPER, co=COMPANY, limits=UI[lang]["limits"]))
        elif cmd == "lang":
            if arg in LANGS:
                lang = arg
                save_lang(lang)
                print_banner(lang)
            else:
                print(pre + "lang ar|en|fr")
        elif cmd == "check" and arg:
            do_check(arg.split()[0], lang)
        elif cmd == "batch" and arg:
            do_batch(arg.split()[0], lang)
        elif cmd == "history":
            do_history(lang)
        elif cmd == "stats":
            do_stats(lang)
        elif "@" in line and " " not in line:
            do_check(line, lang)
        else:
            print(pre + UI[lang]["unknown_cmd"])

def main(argv):
    lang = load_lang()
    args = list(argv[1:])
    if "--lang" in args:
        i = args.index("--lang")
        if i + 1 < len(args) and args[i + 1] in LANGS:
            lang = args[i + 1]
            save_lang(lang)
        del args[i:i + 2]
    if not args:
        console(lang)
        return 0
    cmd = args[0].lower()
    if cmd == "check" and len(args) >= 2:
        print_banner(lang)
        do_check(args[1], lang)
    elif cmd == "batch" and len(args) >= 2:
        print_banner(lang)
        do_batch(args[1], lang)
    elif cmd == "history":
        do_history(lang)
    elif cmd == "stats":
        do_stats(lang)
    elif cmd in ("help", "-h", "--help"):
        print_banner(lang)
        print((RLM if lang == "ar" else "") + UI[lang]["help"])
    elif "@" in args[0]:
        print_banner(lang)
        do_check(args[0], lang)
    else:
        print(UI[lang]["unknown_cmd"])
        return 2
    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv))
