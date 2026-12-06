<?php
/**
 * Shows a user's profile: the user given by user_id or login, else the user being viewed, else the
 * logged-in user.
 *
 * $Header$
 *
 * Copyright (c) 2004 bitweaver.org
 * Copyright (c) 2003 tikwiki.org
 * Copyright (c) 2002-2003, Luis Argerich, Garland Foster, Eduardo Polidor, et. al.
 * All Rights Reserved. See below for details and a complete list of authors.
 * Licensed under the GNU LESSER GENERAL PUBLIC LICENSE. See http://www.gnu.org/copyleft/lesser.html for details
 *
 * $Id$
 * @package users
 * @subpackage modules
 */
global $gQueryUser, $gBitUser, $gBitSmarty, $moduleParams;
extract( $moduleParams );

if( !empty( $module_params['user_id'] )) {
	$user = new RolePermUser( $module_params['user_id'] );
	$user->load();
	$userInfo = &$user->mInfo;
	$userPrefs = &$user->mPrefs;
} elseif( !empty( $module_params['login'] )) {
	$user = new RolePermUser();
	$user->load(null,$module_params['login']);
	$userInfo = &$user->mInfo;
	$userPrefs = &$user->mPrefs;
} elseif( !empty( $gQueryUser->mInfo )) {
	$userInfo = &$gQueryUser->mInfo;
	$userPrefs = &$gQueryUser->mPrefs;
} elseif( !empty( $gBitUser->mInfo )) {
	$userInfo = &$gBitUser->mInfo;
	$userPrefs = &$gBitUser->mPrefs;
}

$gBitSmarty->assign( 'userInfo', $userInfo );
$gBitSmarty->assign( 'userPrefs', $userPrefs );
?>
